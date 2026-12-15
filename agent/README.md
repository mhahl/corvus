# corvus-agent

Security-hardened Python agent and CLI for **Linux (RHEL 9/10, Fedora)** and **FreeBSD** that automates local `root` and user account password and SSH key rotation with central escrow in **Corvus**.

## Features

- **Zero-Lockout Escrow Ordering (`push` mode)**: Generates CSPRNG passwords and ephemeral `ssh-keygen` keypairs locally, escrows the new version to Corvus (`PUT /api/v1/secrets/by-path?create=true`) **before** mutating `/etc/shadow`, `/etc/master.passwd`, or `~/.ssh/authorized_keys`.
- **Optional `pull` Mode**: Synchronizes passwords and SSH keys from Corvus to local OS accounts when remote versions change.
- **Least-Privilege `MachineAccount` Auth**: Uses a `MachineAccount` token (`corvus_ma_*`) bound to Corvus's built-in `corvus-agent` `ClusterRole` (write-only escrow without secret decryption or deletion rights), or a Personal Access Token (`corvus_pat_*`).
- **Single-File Configuration**: Configured via `/etc/corvus/config.toml` (`chmod 0600`).
- **Configurable Vault Paths**: Defaults to `/servers/{fqdn}/{username}/password` and `/servers/{fqdn}/{username}/ssh`, customizable via `base_path`, `password_secret_template`, `ssh_secret_template`, `fqdn`, or per-account `password_secret_path` / `ssh_secret_path` using `{fqdn}`, `{hostname}`, `{short_hostname}`, `{os}`, `{username}`, and `{base_path}`.
- **Cross-Platform OS Backends**:
  - **Linux**: `chpasswd` (stdin), `useradd`/`usermod`, `systemd` service + timer, and automatic SELinux `restorecon` for `~/.ssh`.
  - **FreeBSD**: `pw usermod -h 0` (stdin), `pw useradd`, and native `rc.d` daemon service.
- **Zero External PyPI Runtime Dependencies on Python 3.11+** (`tomli` only on Python 3.9/3.10).

## Quickstart

```bash
# 1. Install (pip, RPM, FreeBSD pkg, or tarball)
pip install corvus-agent

# 2. Initialize /etc/corvus/config.toml (0600)
sudo corvus-agent init-config \
  --url https://corvus.example.com \
  --token corvus_ma_your_token_here

# 3. Validate config, OS tools, and Corvus RBAC connectivity
sudo corvus-agent check-config

# 4. Dry-run & execute rotation
sudo corvus-agent rotate --dry-run
sudo corvus-agent rotate

# 5. Enable systemd timer (RHEL / Fedora)
sudo systemctl enable --now corvus-agent.timer
```

On FreeBSD:

```sh
pkg install corvus-agent
sysrc corvus_agent_enable=YES
service corvus_agent start
```

Manual pages (`man corvus-agent` and `man corvus-agent.toml`) are installed with both the RPM and FreeBSD packages.
