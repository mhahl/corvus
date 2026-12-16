#!/usr/bin/env bash
# Corvus Docker/Podman host backup script.
# Supports encrypted portable 'corvus-maintain backup' snapshots (default) and optional '--pg-dump'.
set -euo pipefail

RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}"
IMAGE="${CORVUS_IMAGE:-localhost/corvus:dev}"
NETWORK="${CORVUS_NETWORK:-corvus-dev-net}"
PG_CONTAINER="${CORVUS_PG_CONTAINER:-corvus-postgres}"
MIGRATOR_URL="${CORVUS_MIGRATOR_DATABASE_URL:-postgresql+psycopg://corvus_migrator:corvus_migrator_dev@postgres:5432/corvus}"
OUT_DIR="${CORVUS_BACKUP_DIR:-$(pwd)/backups}"
S3_MIRROR="${CORVUS_BACKUP_S3_MIRROR:-}"
KEEP_LAST="${CORVUS_BACKUP_KEEP_LAST:-30}"
RETENTION_DAYS="${CORVUS_BACKUP_RETENTION_DAYS:-90}"
PG_DUMP_MODE=false
ALLOW_UNENCRYPTED=false
EXCLUDE_AUDIT=false
EXTRA_ARGS=()

usage() {
    cat <<'EOF'
Usage: scripts/dr-backup.sh [options]

Options:
  --out-dir DIR          Local backup directory (default: ./backups)
  --s3-mirror URI        Optional secondary S3 prefix mirror (e.g. s3://bucket/corvus/)
  --keep-last N          Keep newest N backups (default: 30; 0 disables)
  --retention-days N     Prune backups older than N days (default: 90; 0 disables)
  --pg-dump              Also/instead take a native PostgreSQL custom-format pg_dump (-Fc)
  --exclude-audit-logs   Exclude audit_logs from portable snapshot
  --allow-unencrypted    Allow unencrypted portable snapshot (NOT recommended for production)
  --network NAME         Container network containing PostgreSQL (default: corvus-dev-net)
  --image IMAGE          Corvus container image (default: localhost/corvus:dev)
  -h, --help             Show this help

Encryption environment variables (recommended: use X25519 public key for write-only backups):
  CORVUS_BACKUP_RECIPIENT_KEY   X25519 public key (corvus-bpub-v1:...)
  CORVUS_BACKUP_PASSPHRASE      Symmetric passphrase (alternative to recipient key)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --s3-mirror) S3_MIRROR="$2"; shift 2 ;;
        --keep-last) KEEP_LAST="$2"; shift 2 ;;
        --retention-days) RETENTION_DAYS="$2"; shift 2 ;;
        --pg-dump) PG_DUMP_MODE=true; shift ;;
        --exclude-audit-logs) EXCLUDE_AUDIT=true; shift ;;
        --allow-unencrypted) ALLOW_UNENCRYPTED=true; shift ;;
        --network) NETWORK="$2"; shift 2 ;;
        --image) IMAGE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) EXTRA_ARGS+=("$1"); shift ;;
    esac
done

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR" || true
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"

if [[ "$PG_DUMP_MODE" == "true" ]]; then
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    DUMP_FILE="${ABS_OUT_DIR}/corvus-pgdump-${TS}.dump"
    echo "Running PostgreSQL custom-format pg_dump from container '${PG_CONTAINER}'..."
    "$RUNTIME" exec "$PG_CONTAINER" pg_dump -U postgres -d corvus -Fc --no-owner > "$DUMP_FILE"
    chmod 0600 "$DUMP_FILE"
    sha256sum "$DUMP_FILE" > "${DUMP_FILE}.sha256"
    echo "pg_dump written to ${DUMP_FILE}"
    exit 0
fi

MOUNT_OPT="rw"
USERNS_ARGS=(--user "$(id -u):$(id -g)")
if [[ "$RUNTIME" == "podman" ]]; then
    MOUNT_OPT="rw,Z"
    USERNS_ARGS=(--userns=keep-id:uid=10001,gid=10001)
fi

CMD=(corvus-maintain backup -o /backups/)
if [[ -n "$S3_MIRROR" ]]; then
    CMD+=(-o "$S3_MIRROR")
fi
if [[ "$KEEP_LAST" -gt 0 ]]; then
    CMD+=(--keep-last "$KEEP_LAST")
fi
if [[ "$RETENTION_DAYS" -gt 0 ]]; then
    CMD+=(--retention-days "$RETENTION_DAYS")
fi
if [[ "$EXCLUDE_AUDIT" == "true" ]]; then
    CMD+=(--exclude-audit-logs)
fi
if [[ "$ALLOW_UNENCRYPTED" == "true" ]]; then
    CMD+=(--allow-unencrypted)
fi
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    CMD+=("${EXTRA_ARGS[@]}")
fi

ENV_ARGS=(-e "CORVUS_MIGRATOR_DATABASE_URL=${MIGRATOR_URL}")
for var in \
    CORVUS_BACKUP_RECIPIENT_KEY \
    CORVUS_BACKUP_PASSPHRASE \
    CORVUS_BACKUP_S3_ENDPOINT_URL \
    CORVUS_BACKUP_S3_REGION \
    CORVUS_BACKUP_S3_PATH_STYLE \
    CORVUS_BACKUP_S3_CA_BUNDLE \
    CORVUS_BACKUP_S3_SSE \
    CORVUS_BACKUP_S3_KMS_KEY_ID \
    AWS_ACCESS_KEY_ID \
    AWS_SECRET_ACCESS_KEY \
    AWS_SESSION_TOKEN \
    AWS_REGION; do
    if [[ -n "${!var:-}" ]]; then
        ENV_ARGS+=(-e "${var}=${!var}")
    fi
done

echo "Creating Corvus portable snapshot into ${ABS_OUT_DIR}..."
"$RUNTIME" run --rm \
    --network "$NETWORK" \
    "${USERNS_ARGS[@]}" \
    "${ENV_ARGS[@]}" \
    -v "${ABS_OUT_DIR}:/backups:${MOUNT_OPT}" \
    "$IMAGE" \
    "${CMD[@]}"
