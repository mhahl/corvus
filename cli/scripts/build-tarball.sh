#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-1.0.0}"
OUT_DIR="${2:-${ROOT_DIR}/dist/tar}"
STAGE="$(mktemp -d)"

trap 'rm -rf "${STAGE}"' EXIT

BUNDLE_DIR="${STAGE}/corvus-cli-${VERSION}"
mkdir -p "${BUNDLE_DIR}/wheels" "${OUT_DIR}"

python3 -m pip wheel --no-deps --no-build-isolation --wheel-dir "${BUNDLE_DIR}/wheels" "${ROOT_DIR}"
cp -a "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${BUNDLE_DIR}/"

TAR_PATH="${OUT_DIR}/corvus-cli-${VERSION}.tar.gz"
tar -C "${STAGE}" -czf "${TAR_PATH}" "corvus-cli-${VERSION}"
ls -lh "${TAR_PATH}"
