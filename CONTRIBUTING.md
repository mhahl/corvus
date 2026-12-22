# Contributing to Corvus

Thanks for contributing to Corvus! For local environment setup, frontend builds, test commands, and Alembic migration rules, see the [Developer & Testing Guide](docs/development.md).

## Branching & Pull Request Workflow

Develop on **feature branches** and open a pull request targeting `main` rather than committing directly to `main`:

```bash
git checkout main && git pull --ff-only
git checkout -b feat/short-description
# ...make changes and run local tests...
git commit -m "feat(scope): concise summary"
git push -u origin feat/short-description
```

Open a PR against `main`. Once CI passes, merge into `main`.

### Commit Message Style

Use [Conventional Commits](https://www.conventionalcommits.org/) matching repository history:

- `feat(<scope>): ...` — new functionality
- `fix(<scope>): ...` — bug or security fixes
- `ci(<scope>): ...` — workflow, Dependabot, or packaging CI changes
- `docs(<scope>): ...` — documentation or licensing updates
- `chore(<scope>): ...` — dependency bumps and maintenance
- `test(<scope>): ...` — test-only changes

Append `[skip ci]` to a commit message only when you intentionally need to skip CI on an ad-hoc commit.

## CI/CD Matrix

Workflows are tuned to avoid redundant runs on feature branches and docs-only edits:

| Event | What Runs |
| --- | --- |
| **Push to feature branch (no PR)** | Nothing (use **Run workflow / `workflow_dispatch`** if needed) |
| **Pull Request to `main`** | Fast unit/integration tests, lint, frontend build, and container build-only smoke test (`push: false`). Markdown (`**/*.md`) and `LICENSE` edits are ignored. Stale runs on the same PR are cancelled automatically. |
| **PR touching packaging/deps** | Also runs `build-rpm` and `build-freebsd-pkg` when `pyproject.toml`, `packaging/**`, `scripts/build-*`, or the workflow file changes. |
| **Merge/push to `main`** | `agent-ci.yml`, `cli-ci.yml`, and `server-ci.yml` do not re-run (already tested on the PR). `server-image.yml` builds and publishes the rolling `latest` / `sha-*` container image to GHCR. |
| **Release tag (`v*`, `server-v*`, `agent-v*`, `cli-v*`)** | Full pipeline: tests, wheels/tarballs, all RPMs, FreeBSD `.pkg`, multi-arch container image push (`linux/amd64`, `linux/arm64`), and GitHub Release publication. |

### Recommended Branch Ruleset (`main`)

In GitHub **Settings → Rules → Rulesets**, configure `main` to:

- Require a pull request before merging.
- Require status checks to pass (e.g., `Build Frontend Assets`, `Server Unit & Integration Tests`, `build-and-push`, plus `agent`/`cli` checks as needed).
- Block force pushes and branch deletions.

## Dependency & Licence Hygiene

- Dependency updates are managed via [`.github/dependabot.yml`](.github/dependabot.yml) with grouped minor/patch updates and capped open PR limits.
- Keep `cli/pyproject.toml` runtime lower bounds (`click`, `PyYAML`) compatible with EL10/Fedora RPM packages.
- When adding or replacing dependencies or bundled frontend assets, update [`THIRD_PARTY_LICENCES.md`](THIRD_PARTY_LICENCES.md) and confirm compatibility with Corvus's [MIT License](LICENSE).

## Security

Please follow [SECURITY.md](SECURITY.md) for reporting vulnerabilities instead of opening public issues.
