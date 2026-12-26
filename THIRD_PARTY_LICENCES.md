# Third-Party Licences

Corvus (`corvus`, `corvus-agent`, `corvus-cli`) is released under the [MIT License](LICENSE).

This document lists all direct dependencies, key transitive dependencies, bundled frontend assets, fonts, and container/dev-stack images used by Corvus, along with their SPDX licence identifiers and compliance notes.

> **Disclaimer:** This inventory is maintained for engineering licence review and compliance hygiene and does not constitute formal legal advice.

---

## Compliance Summary

**Overall status: Compliant with MIT licensing** with the following obligations and notes:

1. **No strong copyleft (GPL/AGPL/SSPL) application dependencies.** All Python and npm application dependencies are permissive (`MIT`, `BSD-3-Clause`, `0BSD`, `Apache-2.0`, `PSF-2.0`, `CC0-1.0`) or weak-copyleft used unmodified as external dependencies (`LGPL-3.0-only`, `MPL-2.0`).
2. **`psycopg` & `psycopg-binary` (`LGPL-3.0-only`):** Dynamically imported unmodified as external Python packages. Corvus does not vendor, statically link, modify, or restrict replacement of `psycopg`, keeping the MIT-licensed server compatible. If redistributing standalone bundles containing `psycopg`, retain its LGPL-3.0 notice and allow users to replace the library.
3. **Bundled fonts (`OFL-1.1`):** Inter, Plus Jakarta Sans, and JetBrains Mono `.woff2` files are copied into the server container image at build time. Under the SIL Open Font License 1.1, fonts may not be sold standalone and must be accompanied by their copyright and OFL-1.1 licence notices.
4. **Bundled frontend JS/CSS (`MIT`, `0BSD`):** `htmx.min.js`, `alpine-csp.min.js`, CodeMirror, daisyUI, Tailwind CSS, and `js-yaml` are bundled/copied into the server container image. `server/Dockerfile` collects upstream `LICENSE*` / `COPYING*` / `NOTICE*` / `OFL*` files from `node_modules/` into `/app/THIRD_PARTY_LICENSES/` and copies `server/LICENSE` into `/app/LICENSE`.
5. **Apache-2.0 dependencies (`boto3`, `botocore`, `s3transfer`, `cryptography` / OpenSSL, `coverage`, `prometheus-client`, `structlog`, `packaging`, `python-dateutil`, `libargon2`):** Retain upstream `LICENSE` / `NOTICE` files when redistributing (preserved automatically in installed Python `*.dist-info/` metadata).
6. **`certifi` (`MPL-2.0`, transitive via `botocore`):** File-level weak copyleft; compliant when imported unmodified.
7. **Container base images (`python:3.12-slim`, `node:26-alpine`, `postgres:16-alpine`):** `node:26-alpine` is build-stage only and excluded from the runtime image. OS userland packages in Debian/Alpine base images include GPL/LGPL/MIT/BSD components governed by their respective upstream distribution licences when redistributing container images.
8. **Python packaging metadata:** `license = {text = "MIT"}` is intentionally retained across `pyproject.toml` files rather than migrating to PEP 639 (`license = "MIT"`) because `corvus-agent` supports Python 3.9+ and EL9/EL10 RPM builds use older `setuptools`.

---

## 1. Server Python Dependencies (`server/pyproject.toml`)

### Runtime Dependencies

| Package | Constraint | Licence (SPDX) | Upstream / Notes |
| --- | --- | --- | --- |
| `Flask` | `>=3.1.3,<4.0` | `BSD-3-Clause` | https://github.com/pallets/flask |
| `gunicorn` | `>=27.0.1,<28.0` | `MIT` | https://github.com/benoitc/gunicorn |
| `SQLAlchemy` | `>=2.1.10,<3.0` | `MIT` | https://github.com/sqlalchemy/sqlalchemy |
| `psycopg[binary]` | `>=3.3.10,<4.0` | `LGPL-3.0-only` | https://github.com/psycopg/psycopg — Weak copyleft; imported unmodified |
| `alembic` | `>=1.20.1,<2.0` | `MIT` | https://github.com/sqlalchemy/alembic |
| `pydantic` | `>=2.14.4,<3.0` | `MIT` | https://github.com/pydantic/pydantic |
| `PyYAML` | `>=6.0.5,<7.0` | `MIT` | https://github.com/yaml/pyyaml |
| `cryptography` | `>=51.0.1,<52.0` | `Apache-2.0 OR BSD-3-Clause` | https://github.com/pyca/cryptography — Wheels bundle OpenSSL (`Apache-2.0`) |
| `argon2-cffi` | `>=25.1.0,<26.0` | `MIT` | https://github.com/hynek/argon2-cffi — Uses `argon2-cffi-bindings` (`MIT`) / `libargon2` (`CC0-1.0 OR Apache-2.0`) |
| `structlog` | `>=26.1.0,<27.0` | `Apache-2.0 OR MIT` | https://github.com/hynek/structlog |
| `click` | `>=8.5.1,<9.0` | `BSD-3-Clause` | https://github.com/pallets/click |
| `prometheus-client` | `>=0.21.0,<1.0` | `Apache-2.0` | https://github.com/prometheus/client_python — Dedicated `:9090` multiprocess metrics exporter |

### Optional Runtime Dependencies (`[project.optional-dependencies].s3`)

| Package | Constraint | Licence (SPDX) | Upstream / Notes |
| --- | --- | --- | --- |
| `boto3` | `>=1.45.5,<2.0` | `Apache-2.0` | https://github.com/boto/boto3 |

### Build & Development Dependencies

| Package | Constraint | Licence (SPDX) | Scope |
| --- | --- | --- | --- |
| `setuptools` | `>=84.2.1` | `MIT` | Build backend |
| `pytest` | `>=9.2.0` | `MIT` | Dev/test only |
| `pytest-cov` | `>=7.1.0` | `MIT` | Dev/test only |
| `ruff` | `>=0.17.8` | `MIT` | Dev/lint only |

---

## 2. Agent Python Dependencies (`agent/pyproject.toml`)

| Package | Constraint | Licence (SPDX) | Scope |
| --- | --- | --- | --- |
| `tomli` | `>=2.0.0` (Python `<3.11` only) | `MIT` | Runtime (stdlib `tomllib` used on 3.11+) |
| `setuptools` | `>=68.0` | `MIT` | Build backend |
| `pytest` | `>=8.0` | `MIT` | Dev/test only |
| `pytest-cov` | `>=5.0` | `MIT` | Dev/test only |
| `ruff` | `>=0.4` | `MIT` | Dev/lint only |
| `build` | `>=1.0` | `MIT` | Dev/build only |

---

## 3. CLI Python Dependencies (`cli/pyproject.toml`)

| Package | Constraint | Licence (SPDX) | Scope / Notes |
| --- | --- | --- | --- |
| `click` | `>=8.1.0` | `BSD-3-Clause` | Runtime (distro-compatible lower bound for EL10/Fedora RPMs) |
| `PyYAML` | `>=6.0.0` | `MIT` | Runtime (distro-compatible lower bound for EL10/Fedora RPMs) |
| `setuptools` | `>=68.0` | `MIT` | Build backend |
| `pytest` | `>=9.2.0` | `MIT` | Dev/test only |
| `pytest-cov` | `>=7.1.0` | `MIT` | Dev/test only |
| `ruff` | `>=0.4` | `MIT` | Dev/lint only |
| `build` | `>=1.6.1` | `MIT` | Dev/build only |

---

## 4. Key Transitive Python Dependencies

| Package | Introduced By | Licence (SPDX) | Notes |
| --- | --- | --- | --- |
| `Werkzeug` | `Flask` | `BSD-3-Clause` | Runtime |
| `Jinja2` | `Flask` | `BSD-3-Clause` | Runtime |
| `MarkupSafe` | `Jinja2`, `Werkzeug` | `BSD-3-Clause` | Runtime |
| `itsdangerous` | `Flask` | `BSD-3-Clause` | Runtime |
| `blinker` | `Flask` | `MIT` | Runtime |
| `Mako` | `alembic` | `MIT` | Runtime |
| `cffi` | `cryptography`, `argon2-cffi-bindings` | `MIT` | Runtime |
| `pycparser` | `cffi` | `BSD-3-Clause` | Runtime |
| `argon2-cffi-bindings` | `argon2-cffi` | `MIT` | Bundles `libargon2` (`CC0-1.0 OR Apache-2.0`) |
| `pydantic-core` | `pydantic` | `MIT` | Runtime |
| `annotated-types` | `pydantic` | `MIT` | Runtime |
| `typing-extensions` | `pydantic`, `SQLAlchemy`, `alembic`, `psycopg` | `PSF-2.0` | Runtime |
| `typing-inspection` | `pydantic` | `MIT` | Runtime |
| `psycopg-binary` | `psycopg[binary]` | `LGPL-3.0-only` | Bundles `libpq` (`PostgreSQL`) |
| `botocore` | `boto3` | `Apache-2.0` | Optional `s3` extra |
| `s3transfer` | `boto3` | `Apache-2.0` | Optional `s3` extra |
| `jmespath` | `boto3`, `botocore` | `MIT` | Optional `s3` extra |
| `urllib3` | `botocore` | `MIT` | Optional `s3` extra |
| `python-dateutil` | `botocore` | `Apache-2.0 OR BSD-3-Clause` | Optional `s3` extra |
| `six` | `python-dateutil` | `MIT` | Optional `s3` extra |
| `certifi` | `botocore` (via transitive HTTP stack) | `MPL-2.0` | File-level weak copyleft; unmodified |
| `coverage` | `pytest-cov` | `Apache-2.0` | Dev/test only |
| `pluggy` | `pytest` | `MIT` | Dev/test only |
| `iniconfig` | `pytest` | `MIT` | Dev/test only |
| `packaging` | `pytest`, `build`, `setuptools` | `Apache-2.0 OR BSD-2-Clause` | Dev/build |

---

## 5. Server Frontend Assets & Fonts (`server/package.json`)

These packages are declared under `devDependencies` for asset compilation. The compiled JS/CSS and font binaries listed under **Redistributed in Runtime Image** are shipped in the server container image; upstream licence files are collected automatically into `/app/THIRD_PARTY_LICENSES/` by `server/Dockerfile`.

| Package | Version Range | Licence (SPDX) | Redistributed in Runtime Image? |
| --- | --- | --- | --- |
| `@alpinejs/csp` | `^3.14.8` | `MIT` | Yes (`alpine-csp.min.js`) |
| `@codemirror/autocomplete` | `^6.20.4` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/commands` | `^6.11.2` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/lang-yaml` | `^6.1.3` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/language` | `^6.13.1` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/lint` | `^6.9.8` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/search` | `^6.7.3` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/state` | `^6.7.6` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@codemirror/view` | `^6.44.2` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `@fontsource-variable/inter` | `^5.3.2` | `OFL-1.1` | Yes (`inter-latin-wght-normal.woff2`) |
| `@fontsource-variable/jetbrains-mono` | `^5.3.1` | `OFL-1.1` | Yes (`jetbrains-mono-latin-wght-normal.woff2`) |
| `@fontsource-variable/plus-jakarta-sans` | `^5.3.1` | `OFL-1.1` | Yes (`plus-jakarta-sans-latin-wght-normal.woff2`) |
| `@lezer/highlight` | `^1.2.5` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `daisyui` | `^5.8.3` | `MIT` | Yes (compiled into `app.css`) |
| `htmx.org` | `^2.0.4` | `0BSD` | Yes (`htmx.min.js`; switched from BSD-2-Clause in 2.0) |
| `js-yaml` | `^5.5.1` | `MIT` | Yes (bundled in `yaml-editor.min.js`) |
| `tailwindcss` | `^4.3.5` | `MIT` | Yes (compiled into `app.css`) |
| `@tailwindcss/cli` | `^4.3.5` | `MIT` | Build-time only |
| `esbuild` | `^0.28.2` | `MIT` | Build-time only |

---

## 6. Container Images & Local Dev Stack (`server/Dockerfile`, `docker-compose.yml`)

| Image | Tag | Primary Licence | Notes |
| --- | --- | --- | --- |
| `node` | `26-alpine` | `MIT` (Node.js) + `GPL-2.0`/mixed (Alpine OS) | Build-stage only; not in runtime image |
| `python` | `3.12-slim` | `PSF-2.0` (CPython) + Debian OS packages | Runtime base image |
| `docker.io/library/postgres` | `16-alpine` | `PostgreSQL` + `GPL-2.0`/mixed (Alpine OS) | External service (Compose / CI / dev) |
| `quay.io/oauth2-proxy/oauth2-proxy` | `v7.15.6` | `MIT` | External sidecar/proxy (Compose / dev) |

---

## Packaging Notice Verification

- **Source repository:** [LICENSE](LICENSE) and this file (`THIRD_PARTY_LICENCES.md`).
- **Server container image (`server/Dockerfile`):** Ships `/app/LICENSE` and upstream frontend/font licences under `/app/THIRD_PARTY_LICENSES/`, plus Python `*.dist-info/` licence metadata in site-packages.
- **Agent RPM / tarball / FreeBSD pkg:** Ships `MIT` `LICENSE` via `%license LICENSE` (RPM), tarball root (`agent/LICENSE`), and `/usr/local/share/licenses/corvus-agent-<version>/LICENSE` (FreeBSD pkg).
- **CLI RPM / tarball:** Ships `MIT` `LICENSE` via `%license LICENSE` (RPM) and tarball root (`cli/LICENSE`).
