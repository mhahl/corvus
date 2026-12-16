#!/usr/bin/env bash
# Corvus Docker/Podman host restore script (supports portable corvus-maintain archives and pg_dump files).
set -euo pipefail

RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}"
IMAGE="${CORVUS_IMAGE:-localhost/corvus:dev}"
NETWORK="${CORVUS_NETWORK:-corvus-dev-net}"
PG_CONTAINER="${CORVUS_PG_CONTAINER:-corvus-postgres}"
APP_CONTAINER="${CORVUS_APP_CONTAINER:-corvus-app}"
MIGRATOR_URL="${CORVUS_MIGRATOR_DATABASE_URL:-postgresql+psycopg://corvus_migrator:corvus_migrator_dev@postgres:5432/corvus}"
APP_URL="${CORVUS_DATABASE_URL:-postgresql+psycopg://corvus_app:corvus_app_dev@postgres:5432/corvus}"

BACKUP_INPUT=""
PG_DUMP_MODE=false
CLEAN=false
CONFIRM_OVERWRITE=false
AUTO_MIGRATE=true
DRY_RUN=false
RESTART_APP=true

usage() {
    cat <<'EOF'
Usage: scripts/dr-restore.sh --backup <PATH_OR_S3_URI> [options]

Options:
  --backup PATH|S3_URI   Backup archive (.corvus-backup.enc / .corvus-backup / s3://...) or .dump file
  --clean                Clear existing database tables before restoring
  --confirm-overwrite    Confirm overwriting existing database rows (required with --clean)
  --no-auto-migrate      Disable staged cross-version Alembic migration
  --dry-run              Verify archive & KEK compatibility without modifying PostgreSQL
  --pg-dump              Restore a PostgreSQL custom-format .dump file via pg_restore
  --no-restart           Do not stop/restart the running corvus-app container
  --network NAME         Container network containing PostgreSQL (default: corvus-dev-net)
  --image IMAGE          Corvus container image (default: localhost/corvus:dev)
  -h, --help             Show this help

Required decryption environment variables (depending on backup mode):
  CORVUS_MASTER_KEY / CORVUS_MASTER_KEYS_JSON   Master KEK(s) for verification & runtime
  CORVUS_BACKUP_PRIVATE_KEY                     X25519 private key (if backup used --recipient-key)
  CORVUS_BACKUP_PASSPHRASE                      Passphrase (if backup used --passphrase)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --backup) BACKUP_INPUT="$2"; shift 2 ;;
        --clean) CLEAN=true; shift ;;
        --confirm-overwrite) CONFIRM_OVERWRITE=true; shift ;;
        --no-auto-migrate) AUTO_MIGRATE=false; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        --pg-dump) PG_DUMP_MODE=true; shift ;;
        --no-restart) RESTART_APP=false; shift ;;
        --network) NETWORK="$2"; shift 2 ;;
        --image) IMAGE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ -z "$BACKUP_INPUT" ]]; then
    echo "Error: --backup is required." >&2
    usage
    exit 1
fi

stop_app_if_running() {
    if [[ "$RESTART_APP" == "true" && "$DRY_RUN" == "false" ]]; then
        if "$RUNTIME" ps --format '{{.Names}}' | grep -qx "$APP_CONTAINER"; then
            echo "Stopping ${APP_CONTAINER} before restore..."
            "$RUNTIME" stop "$APP_CONTAINER" >/dev/null
        fi
    fi
}

start_app_if_needed() {
    if [[ "$RESTART_APP" == "true" && "$DRY_RUN" == "false" ]]; then
        if "$RUNTIME" ps -a --format '{{.Names}}' | grep -qx "$APP_CONTAINER"; then
            echo "Starting ${APP_CONTAINER}..."
            "$RUNTIME" start "$APP_CONTAINER" >/dev/null
        fi
    fi
}

if [[ "$PG_DUMP_MODE" == "true" ]]; then
    if [[ ! -f "$BACKUP_INPUT" ]]; then
        echo "Error: pg_dump file not found: $BACKUP_INPUT" >&2
        exit 1
    fi
    if [[ "$CONFIRM_OVERWRITE" != "true" ]]; then
        echo "Error: --pg-dump restore requires --confirm-overwrite." >&2
        exit 1
    fi
    stop_app_if_running
    echo "Restoring pg_dump '${BACKUP_INPUT}' into '${PG_CONTAINER}'..."
    "$RUNTIME" exec -i "$PG_CONTAINER" pg_restore -U postgres -d corvus --clean --if-exists --no-owner --role=corvus_migrator < "$BACKUP_INPUT"
    start_app_if_needed
    echo "pg_restore completed. Run 'corvus-maintain dr-check' to verify RLS, triggers, and KEK decryptability."
    exit 0
fi

MOUNT_ARGS=()
USERNS_ARGS=()
INPUT_ARG="$BACKUP_INPUT"
if [[ "$BACKUP_INPUT" != s3://* && "$BACKUP_INPUT" != S3://* ]]; then
    if [[ ! -f "$BACKUP_INPUT" ]]; then
        echo "Error: Backup file not found: $BACKUP_INPUT" >&2
        exit 1
    fi
    ABS_DIR="$(cd "$(dirname "$BACKUP_INPUT")" && pwd)"
    BASE_NAME="$(basename "$BACKUP_INPUT")"
    MOUNT_OPT="ro"
    if [[ "$RUNTIME" == "podman" ]]; then
        MOUNT_OPT="ro,Z"
        USERNS_ARGS=(--userns=keep-id:uid=10001,gid=10001)
    fi
    MOUNT_ARGS=(-v "${ABS_DIR}:/restore:${MOUNT_OPT}")
    INPUT_ARG="/restore/${BASE_NAME}"
fi

CMD=(corvus-maintain restore --input "$INPUT_ARG")
[[ "$CLEAN" == "true" ]] && CMD+=(--clean)
[[ "$CONFIRM_OVERWRITE" == "true" ]] && CMD+=(--confirm-overwrite)
[[ "$AUTO_MIGRATE" == "true" ]] && CMD+=(--auto-migrate)
[[ "$DRY_RUN" == "true" ]] && CMD+=(--dry-run)

ENV_ARGS=(
    -e "CORVUS_MIGRATOR_DATABASE_URL=${MIGRATOR_URL}"
    -e "CORVUS_DATABASE_URL=${APP_URL}"
)
for var in \
    CORVUS_MASTER_KEY \
    CORVUS_MASTER_KEYS_JSON \
    CORVUS_ACTIVE_KEY_VERSION \
    CORVUS_BACKUP_PRIVATE_KEY \
    CORVUS_BACKUP_PASSPHRASE \
    CORVUS_BACKUP_S3_ENDPOINT_URL \
    CORVUS_BACKUP_S3_REGION \
    CORVUS_BACKUP_S3_PATH_STYLE \
    CORVUS_BACKUP_S3_CA_BUNDLE \
    AWS_ACCESS_KEY_ID \
    AWS_SECRET_ACCESS_KEY \
    AWS_SESSION_TOKEN \
    AWS_REGION; do
    if [[ -n "${!var:-}" ]]; then
        ENV_ARGS+=(-e "${var}=${!var}")
    fi
done

stop_app_if_running

echo "Running corvus-maintain restore..."
"$RUNTIME" run --rm \
    --network "$NETWORK" \
    "${USERNS_ARGS[@]}" \
    "${ENV_ARGS[@]}" \
    "${MOUNT_ARGS[@]}" \
    "$IMAGE" \
    "${CMD[@]}"

start_app_if_needed
echo "Restore workflow complete."
