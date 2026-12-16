#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-1.0.0}"
OUT_DIR="${2:-${ROOT_DIR}/dist/rpm}"
TOPDIR="$(mktemp -d)"

trap 'rm -rf "${TOPDIR}"' EXIT

mkdir -p "${TOPDIR}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

TAR_STAGE="$(mktemp -d)"
mkdir -p "${TAR_STAGE}/corvus-cli-${VERSION}"
cp -a "${ROOT_DIR}/pyproject.toml" "${ROOT_DIR}/README.md" "${ROOT_DIR}/LICENSE" "${TAR_STAGE}/corvus-cli-${VERSION}/"
cp -a "${ROOT_DIR}/src" "${ROOT_DIR}/packaging" "${TAR_STAGE}/corvus-cli-${VERSION}/"

tar -C "${TAR_STAGE}" -czf "${TOPDIR}/SOURCES/corvus-cli-${VERSION}.tar.gz" "corvus-cli-${VERSION}"
rm -rf "${TAR_STAGE}"

cp "${ROOT_DIR}/packaging/rpm/corvus-cli.spec" "${TOPDIR}/SPECS/corvus-cli.spec"

rpmbuild -ba \
  --define "_topdir ${TOPDIR}" \
  --define "_version ${VERSION}" \
  "${TOPDIR}/SPECS/corvus-cli.spec"

find "${TOPDIR}/RPMS" "${TOPDIR}/SRPMS" -type f -name '*.rpm' -exec cp -v {} "${OUT_DIR}/" \;
