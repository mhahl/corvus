# corvus-agent

Security-hardened, strictly push-only Python agent and CLI for **Linux (RHEL 9/10, Fedora)** and **FreeBSD** that automates local `root` and user account password and SSH key rotation with central escrow in **Corvus**.

## Features

- **Strictly Push-Only Escrow Ordering:** Generates CSPRNG passwords and ephemeral `ssh-keygen` keypairs locally, escrows the new version to Corvus (`PUT /api/v1/secrets/by-path?create=true`) **before** mutating `/etc/shadow`, `/etc/master.passwd`, or `~/.ssh/authorized_keys`. The agent never decrypts or pulls secrets from Corvus.
- **KVM/IPMI-Friendly Passwords by Default:** Generates `5x4` unambiguous alphanumeric grouped passwords (e.g., `Xk7m-Qp9r-Tn4w-Vb2z-Hj6c`, ~110 bits entropy) for reliable manual entry over out-of-band BMC/iDRAC/iLO consoles, with optional `random` and `passphrase` modes.
- **Two-Phase Metadata Status & Failure Circuit Breaker:** Escrows with `agent-status=pending-apply`, confirms `agent-status=applied` / `agent-applied-version=vN` via in-place metadata updates (`PUT /api/v1/secrets/by-path/metadata`), and pauses after repeated local OS apply failures (`max_consecutive_failures = 3`) so host errors never burn vault versions endlessly.
- **On-Demand Rotation via Generic Expiry:** Polls metadata every 15 minutes (`corvus-agent.timer` / FreeBSD `rc.d`). Expiring a secret in Corvus (Web UI **Set expiry** or `corvus secret expiry <path> --now`) triggers a local push-only rotation on the next poll.
- **Least-Privilege `MachineAccount` Auth:** Uses a per-host `MachineAccount` token (`corvus_ma_*`) bound to Corvus's built-in `secret-escrow` `ClusterRole` (`directories: [get, create]`, `secrets: [get, create, update]` — no decryption, no listing, no deletion).
- **Single-File Configuration:** Configured via `/etc/corvus/config.toml` (Linux) or `/usr/local/etc/corvus/config.toml` (FreeBSD) (`chmod 0600`), with strict TOML key validation.
- **Configurable Vault Paths & Labels:** Defaults to `/servers/{fqdn}/{username}/password` and `/servers/{fqdn}/{username}/ssh`, customizable via `base_path`, `password_secret_template`, `ssh_secret_template`, `fqdn`, `labels`, or per-account overrides.
- **Cross-Platform OS Backends:**
  - **Linux:** `chpasswd` (stdin), `useradd`/`usermod`, `systemd` service + 15-minute timer, and automatic SELinux `restorecon` for `~/.ssh`.
  - **FreeBSD:** `pw usermod -h 0` (stdin), `pw useradd`, and native `rc.d` daemon service (with `SIGHUP`/`SIGUSR1` immediate-run signals).
- **Zero External PyPI Runtime Dependencies on Python 3.11+** (`tomli` only on Python 3.9/3.10).

## Quickstart

```bash
# 1. Install (pip, RPM, FreeBSD pkg, or tarball)
pip install corvus-agent

# 2. Initialize config.toml (0600; prompts interactively for token if omitted on a TTY)
sudo corvus-agent init-config \
  --url https://corvus.example.com \
  --token-file /root/ma.tok

# 3. Validate config, OS tools, resolved paths, and Corvus RBAC bindings
sudo corvus-agent check-config

# 4. Dry-run & execute rotation
sudo corvus-agent rotate --dry-run
sudo corvus-agent rotate

# 5. Enable systemd timer (RHEL / Fedora — 15m poll)
sudo systemctl enable --now corvus-agent.timer
```

On FreeBSD:

```sh
pkg install corvus-agent
sysrc corvus_agent_enable=YES
service corvus_agent start
```

Manual pages (`man corvus-agent` and `man corvus-agent.toml`) are installed with both the RPM and FreeBSD packages.
