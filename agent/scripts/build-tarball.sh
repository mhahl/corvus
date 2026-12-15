#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-0.1.0}"
OUT_DIR="${2:-${ROOT_DIR}/dist/tar}"
STAGE="$(mktemp -d)"

trap 'rm -rf "${STAGE}"' EXIT

BUNDLE_DIR="${STAGE}/corvus-agent-${VERSION}-linux-freebsd"
mkdir -p "${BUNDLE_DIR}/wheels" "${OUT_DIR}"

python3 -m pip wheel --no-deps --no-build-isolation --wheel-dir "${BUNDLE_DIR}/wheels" "${ROOT_DIR}"
cp -a "${ROOT_DIR}/packaging" "${BUNDLE_DIR}/"
cp -a "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${BUNDLE_DIR}/"
cp -a "${ROOT_DIR}/packaging/tar/install.sh" "${BUNDLE_DIR}/install.sh"
chmod 0755 "${BUNDLE_DIR}/install.sh"

TAR_PATH="${OUT_DIR}/corvus-agent-${VERSION}-linux-freebsd.tar.gz"
tar -C "${STAGE}" -czf "${TAR_PATH}" "corvus-agent-${VERSION}-linux-freebsd"
ls -lh "${TAR_PATH}"
