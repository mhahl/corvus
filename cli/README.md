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
# Browse and search
corvus tree
corvus ls /prod
corvus search postgres
corvus expiring --window 30

# Read secrets (masked by default; never decrypts unless requested)
corvus get /prod/db-creds
corvus get /prod/db-creds --reveal
corvus get /prod/db-creds --field password --raw
corvus get /prod/db-creds --field password --copy --clear-after 45

# Create, update, edit, and duplicate secrets
corvus secret create /prod/app-api --type kv -f api_key=abc -f endpoint=https://api.internal
corvus set /prod/app-api -f api_key=rotated-value --note "Q1 rotation"
corvus secret edit /prod/app-api
corvus secret duplicate /prod/app-api --name app-api-staging --to /staging

# Versions, labels, expiry, and single-secret YAML
corvus secret versions /prod/app-api
corvus secret diff /prod/app-api 1 --against 2
corvus secret restore /prod/app-api 1
corvus secret metadata /prod/app-api --set env=prod --set owner=platform
corvus secret expiry /prod/app-api --set 2027-01-01T00:00:00Z

# Directories and Trash
corvus dir create /prod/payments
corvus dir move /prod/payments --name billing
corvus trash list
corvus trash restore <node-uuid>

# RBAC, Machine Accounts, Tokens, Secret Types, Audit, YAML, and Settings
corvus group list
corvus role list
corvus binding list
corvus ma list
corvus ma create --name eso-prod --expires-days 90
corvus token list
corvus secret-type list
corvus audit list --action reveal_secret
corvus audit export --format csv --out audit.csv
corvus yaml export --out corvus-config.yaml
corvus yaml apply -f corvus-config.yaml --dry-run
corvus settings get
corvus settings set --app-name "Secret Server" --env-banner-text "PRE-PROD"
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
cd cli
./scripts/build-rpm.sh 0.1.0
```
