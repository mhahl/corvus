#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
OS_NAME="$(uname -s)"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: install.sh must be run as root" >&2
    exit 1
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
    echo "ERROR: python3 not found" >&2
    exit 1
fi

echo "Installing corvus-agent Python package..."
"${PYTHON_BIN}" -m pip install --no-deps --no-index --find-links "${SCRIPT_DIR}/wheels" corvus-agent

mkdir -p /etc/corvus /var/lib/corvus-agent
chmod 0750 /etc/corvus
chmod 0700 /var/lib/corvus-agent

if [ ! -f /etc/corvus/config.toml ]; then
    cp "${SCRIPT_DIR}/packaging/config.toml.example" /etc/corvus/config.toml
    chmod 0600 /etc/corvus/config.toml
    echo "Installed starter config at /etc/corvus/config.toml (mode 0600)"
fi

if [ "${OS_NAME}" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
    install -m 0644 "${SCRIPT_DIR}/packaging/systemd/corvus-agent.service" /etc/systemd/system/corvus-agent.service
    install -m 0644 "${SCRIPT_DIR}/packaging/systemd/corvus-agent.timer" /etc/systemd/system/corvus-agent.timer
    systemctl daemon-reload
    echo "Installed systemd units. Enable with: systemctl enable --now corvus-agent.timer"
elif [ "${OS_NAME}" = "FreeBSD" ]; then
    install -m 0755 "${SCRIPT_DIR}/packaging/freebsd/corvus_agent" /usr/local/etc/rc.d/corvus_agent
    echo "Installed FreeBSD rc.d script. Enable with: sysrc corvus_agent_enable=YES && service corvus_agent start"
fi

echo "corvus-agent installation complete."
