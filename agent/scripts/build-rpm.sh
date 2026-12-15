#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-0.1.0}"
OUT_DIR="${2:-${ROOT_DIR}/dist/rpm}"
TOPDIR="$(mktemp -d)"

trap 'rm -rf "${TOPDIR}"' EXIT

mkdir -p "${TOPDIR}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

TAR_STAGE="$(mktemp -d)"
mkdir -p "${TAR_STAGE}/corvus-agent-${VERSION}"
cp -a "${ROOT_DIR}/pyproject.toml" "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${TAR_STAGE}/corvus-agent-${VERSION}/"
cp -a "${ROOT_DIR}/src" "${ROOT_DIR}/packaging" "${TAR_STAGE}/corvus-agent-${VERSION}/"

tar -C "${TAR_STAGE}" -czf "${TOPDIR}/SOURCES/corvus-agent-${VERSION}.tar.gz" "corvus-agent-${VERSION}"
rm -rf "${TAR_STAGE}"

cp "${ROOT_DIR}/packaging/rpm/corvus-agent.spec" "${TOPDIR}/SPECS/corvus-agent.spec"

rpmbuild -ba \
  --define "_topdir ${TOPDIR}" \
  --define "_version ${VERSION}" \
  "${TOPDIR}/SPECS/corvus-agent.spec"

find "${TOPDIR}/RPMS" "${TOPDIR}/SRPMS" -type f -name '*.rpm' -exec cp -v {} "${OUT_DIR}/" \;
