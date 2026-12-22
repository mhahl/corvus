#!/bin/sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="${1:-1.0.0}"
OUT_DIR="${2:-${ROOT_DIR}/dist/freebsd}"
STAGEDIR="$(mktemp -d)"

trap 'rm -rf "${STAGEDIR}"' EXIT

mkdir -p "${OUT_DIR}"
mkdir -p "${STAGEDIR}/usr/local/bin"
mkdir -p "${STAGEDIR}/usr/local/etc/rc.d"
mkdir -p "${STAGEDIR}/usr/local/etc/corvus"
mkdir -p "${STAGEDIR}/var/lib/corvus-agent"
mkdir -p "${STAGEDIR}/usr/local/share/man/man8"
mkdir -p "${STAGEDIR}/usr/local/share/man/man5"

PYTHON_BIN="${PYTHON_BIN:-python3}"
PY_VER="$("${PYTHON_BIN}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
PY_PKG_VER="$("${PYTHON_BIN}" -c 'import sys; print(f"python{sys.version_info.major}{sys.version_info.minor}")')"

"${PYTHON_BIN}" -m pip install --no-deps --no-build-isolation --prefix="/usr/local" --root="${STAGEDIR}" "${ROOT_DIR}"

install -m 0755 "${ROOT_DIR}/packaging/freebsd/corvus_agent" "${STAGEDIR}/usr/local/etc/rc.d/corvus_agent"
install -m 0600 "${ROOT_DIR}/packaging/config.toml.example" "${STAGEDIR}/usr/local/etc/corvus/config.toml.sample"
install -m 0644 "${ROOT_DIR}/packaging/man/corvus-agent.8" "${STAGEDIR}/usr/local/share/man/man8/corvus-agent.8"
install -m 0644 "${ROOT_DIR}/packaging/man/corvus-agent.toml.5" "${STAGEDIR}/usr/local/share/man/man5/corvus-agent.toml.5"
install -d -m 0755 "${STAGEDIR}/usr/local/share/licenses/corvus-agent-${VERSION}"
install -m 0644 "${ROOT_DIR}/LICENSE" "${STAGEDIR}/usr/local/share/licenses/corvus-agent-${VERSION}/LICENSE"

cat > "${STAGEDIR}/+MANIFEST" << EOF
name: "corvus-agent"
version: "${VERSION}"
origin: "security/corvus-agent"
comment: "Security-hardened host credential rotation agent for Corvus"
desc: <<EOD
corvus-agent automates periodic rotation of root and local user passwords
and SSH keys on FreeBSD and Linux hosts, escrowing new credentials to a
Corvus secrets vault via MachineAccount or Personal Access Tokens.
EOD
maintainer: "security@corvus.local"
www: "https://github.com/mhahl/corvus"
prefix: "/usr/local"
abi: "FreeBSD:*:*"
licenselogic: "single"
licenses: ["MIT"]
deps: {
  ${PY_PKG_VER}: { origin: "lang/${PY_PKG_VER}" }
}
scripts: {
  post-install: <<EOD
if [ ! -f /usr/local/etc/corvus/config.toml ]; then
  install -m 0600 -o root -g wheel /usr/local/etc/corvus/config.toml.sample /usr/local/etc/corvus/config.toml
fi
EOD
}
EOF

# Generate plist with directory modes
PLIST="$(mktemp)"
trap 'rm -rf "${STAGEDIR}" "${PLIST}"' EXIT
(
  cd "${STAGEDIR}"
  find usr/local \( -type f -o -type l \) ! -path 'usr/local/etc/corvus/config.toml.sample' | sort | sed 's|^|/|'
  echo "@(root,wheel,0600) /usr/local/etc/corvus/config.toml.sample"
  echo "@dir(root,wheel,0750) /usr/local/etc/corvus"
  echo "@dir(root,wheel,0700) /var/lib/corvus-agent"
) > "${PLIST}"

pkg create -r "${STAGEDIR}" -M "${STAGEDIR}/+MANIFEST" -p "${PLIST}" -o "${OUT_DIR}"
ls -lh "${OUT_DIR}"/*.pkg
