# Corvus CLI (`corvus` / `corvus-cli`)

Command-line interface for managing Corvus secrets, directories, trash, RBAC, machine accounts, personal access tokens, secret types, audit logs, YAML configuration, and runtime platform settings.

## Installation

### Fedora

```bash
sudo dnf install ./corvus-cli-*.noarch.rpm
```

### RHEL 10 / AlmaLinux 10

Enable EPEL 10 (provides `python3-click`), then install the RPM:

```bash
sudo dnf install -y epel-release
sudo dnf install -y ./corvus-cli-*.noarch.rpm
```

### From Source (pip)

```bash
cd cli
python3 -m pip install -e ".[dev]"
```

Both `corvus` and `corvus-cli` binaries are installed along with bash, zsh, and fish shell completions and man pages (`man corvus`, `man corvus-cli`).

## Authentication

### Browser OIDC Device Flow (Recommended)

Works with any Corvus deployment behind `oauth2-proxy` (Dex, FreeIPA, Keycloak, Okta) without modifying the upstream identity provider:

```bash
corvus login --url https://secrets.example.com
```

The CLI prints a verification URL and short code. Open the URL in your browser, sign in via OIDC, select a token lifetime (default 30 days), and approve. The CLI stores the issued Personal Access Token in `~/.config/corvus/credentials.toml` with strict `0600` permissions (or in Linux Secret Service when `--keyring` is passed).

### Direct Token (CI / Automation / Machine Accounts)

```bash
corvus login --url https://secrets.example.com --token-stdin < token.txt
# Or pass via environment variables without saving to disk:
export CORVUS_URL=https://secrets.example.com
export CORVUS_TOKEN=cv_ma_...
corvus whoami
```

### Logout

Revokes the CLI access token on the Corvus server and clears local credentials:

```bash
corvus logout
```

## Common Commands

```bash
# Navigate vault directories (stateful per profile; override with CORVUS_PWD)
corvus pwd
corvus mkdir prod/payments
corvus cd prod/payments
corvus ls              # Lists directories and secrets
corvus ls -l           # Extended view with labels and UUIDs
corvus ls -R           # Recursive secret listing
corvus cd ..           # Parent directory
corvus cd -            # Previous directory
corvus tree
corvus search postgres
corvus expiring --window 30

# Manage secrets using relative or absolute paths
corvus create app-api --type kv -f api_key=abc -f endpoint=https://api.internal
corvus get app-api                         # Metadata only (never decrypts)
corvus get app-api --reveal                # Decrypt all fields
corvus get app-api --field api_key --raw   # Raw single field
corvus get app-api --field api_key --copy  # Copy to clipboard (auto-clears in 45s)
corvus set app-api -f api_key=rotated --note "Q1 rotation"
corvus edit app-api                        # Secure 0600 $EDITOR YAML edit
corvus cp app-api ../staging/app-api       # Duplicate secret
corvus mv app-api app-api-v2               # Move or rename secret/directory
corvus rm app-api-v2                       # Soft-delete to Trash

# Versions, labels, expiry, single-secret YAML, and Trash
corvus secret versions app-api
corvus secret diff app-api 1 --against 2
corvus secret restore app-api 1
corvus secret metadata app-api --set env=prod --set owner=platform
corvus secret expiry app-api --set 2027-01-01T00:00:00Z
corvus secret expiry app-api --now
corvus trash list
corvus trash restore <node-uuid>

# Account & Personal Access Tokens
corvus whoami
corvus token list

# Administration (RBAC, Machine Accounts, Secret Types, Audit, YAML, Settings)
corvus adm group list
corvus adm role list
corvus adm binding list
corvus adm ma list
corvus adm ma create --name eso-prod --expires-days 90
corvus adm secret-type list
corvus adm audit list --action reveal_secret
corvus adm audit export --format csv --out audit.csv
corvus adm yaml export --out corvus-config.yaml
corvus adm yaml apply -f corvus-config.yaml --dry-run
corvus adm settings get
corvus adm settings set --app-name "Secret Server" --env-banner-text "PRE-PROD"
```

## Output Formats and Profiles

Global flags work before any subcommand:

- `-o table|json|yaml|raw`: machine-readable or human-readable output
- `--profile <name>` or `CORVUS_PROFILE`: switch between multiple Corvus instances
- `--ca-file <path>` or `CORVUS_CA_FILE`: trust a custom internal CA (such as FreeIPA CA)
- `--allow-insecure-http` or `CORVUS_ALLOW_INSECURE_HTTP=1`: allow `http://` only for local development

## Security Notes

- Plain `http://` URLs are rejected by default.
- `~/.config/corvus/` is enforced to `0700` and `credentials.toml` to `0600`; symlinks and loose permissions fail closed.
- `corvus get` fetches metadata only unless `--reveal`, `--field`, or `--copy` is specified.
- `corvus secret edit` uses an unlinked `0600` file inside a `0700` temporary directory.
- HTTP retries apply only to idempotent `GET`/`HEAD`/`OPTIONS` requests.

## Building RPMs Locally

```bash
# Native host rpmbuild
make -C cli rpm

# Clean container builds (with dnf install + smoke tests)
make -C cli rpm-fedora
make -C cli rpm-el10

# Install the built RPM locally
make -C cli install-rpm
```
