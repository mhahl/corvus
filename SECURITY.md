# Security Policy

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities.

Instead, report suspected vulnerabilities privately via GitHub Security Advisories on this repository, or contact the maintainers directly with:

- Component affected (`server/`, `cli/`, or `agent/`) and version/commit SHA.
- Steps to reproduce or a minimal proof of concept.
- Potential impact (for example: RLS bypass, token leakage, privilege escalation, or encryption weakness).

## Security Design Scope

- **Server (`server/`):** PostgreSQL `FORCE ROW LEVEL SECURITY` isolation under `corvus_app`, AES-256-GCM envelope encryption, three-plane authentication separation (`oauth2-proxy` Web UI, PAT/MA REST API, MA ESO webhook), and immutable audit logging. See [docs/security-architecture.md](docs/security-architecture.md).
- **CLI (`cli/`):** HTTPS-by-default transport, strict `0700`/`0600` symlink-checked credential storage with optional Linux Secret Service (`secret-tool`) keyring backend, OIDC browser device-flow one-time AES-256-GCM token pickup, masked-by-default secret reads, and server-side PAT revocation on `corvus logout`. See [cli/README.md](cli/README.md).
- **Agent (`agent/`):** Escrow-first rotation, strict `0600` config/token file permissions, symlink rejection on SSH file operations, and least-privilege `corvus-agent` MachineAccount bindings. See [agent/README.md](agent/README.md).
