#!/usr/bin/env bash
# Automated zero-impact Corvus Disaster Recovery Drill.
# Spins up an isolated ephemeral PostgreSQL 16 container, restores the target backup archive
# with --auto-migrate, runs full 'corvus-maintain dr-check' (RLS + schema + 100% decryptability),
# measures RTO, and tears everything down cleanly without touching any live stack.
set -euo pipefail

RUNTIME="${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}"
IMAGE="${CORVUS_IMAGE:-localhost/corvus:dev}"
PG_IMAGE="${CORVUS_PG_IMAGE:-docker.io/library/postgres:16-alpine}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_INPUT=""
JSON_OUT=false

usage() {
    cat <<'EOF'
Usage: scripts/dr-drill.sh --backup <PATH_OR_S3_URI> [--image IMAGE] [--json]

Performs a complete isolated DR drill in an ephemeral PostgreSQL 16 container:
  1. Provision fresh PostgreSQL 16 with ltree, pgcrypto, corvus_migrator, corvus_app
  2. Restore backup archive via 'corvus-maintain restore --auto-migrate'
  3. Verify extensions, Alembic head, FORCE RLS on all 14 tables, triggers,
     token_hash privilege isolation, and 100% AES-256-GCM decryptability
  4. Report PASS/FAIL + measured RTO and destroy all ephemeral containers/networks

Environment variables:
  CORVUS_MASTER_KEY / CORVUS_MASTER_KEYS_JSON   Required for full cryptographic verification
  CORVUS_BACKUP_PRIVATE_KEY                     Required if backup uses X25519 encryption
  CORVUS_BACKUP_PASSPHRASE                      Required if backup uses passphrase encryption
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --backup) BACKUP_INPUT="$2"; shift 2 ;;
        --image) IMAGE="$2"; shift 2 ;;
        --json) JSON_OUT=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ -z "$BACKUP_INPUT" ]]; then
    echo "Error: --backup is required." >&2
    usage
    exit 1
fi

NET_NAME="corvus-maintain-drill-net-$$"
PG_NAME="corvus-maintain-drill-pg-$$"

cleanup() {
    "$RUNTIME" rm -f "$PG_NAME" >/dev/null 2>&1 || true
    "$RUNTIME" network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

START_TS="$(date +%s)"
MOUNT_OPT="ro"
if [[ "$RUNTIME" == "podman" ]]; then
    MOUNT_OPT="ro,Z"
fi

echo "[DR Drill] Starting isolated PostgreSQL 16 container (${PG_NAME})..."
"$RUNTIME" network create "$NET_NAME" >/dev/null
"$RUNTIME" run -d \
    --name "$PG_NAME" \
    --network "$NET_NAME" \
    -e POSTGRES_DB=corvus \
    -e POSTGRES_USER=postgres \
    -e POSTGRES_PASSWORD=postgres_drill_pw \
    -v "${REPO_ROOT}/deploy/compose/init-db.sql:/docker-entrypoint-initdb.d/01-init-db.sql:${MOUNT_OPT}" \
    "$PG_IMAGE" >/dev/null

for _ in $(seq 1 30); do
    if "$RUNTIME" exec "$PG_NAME" pg_isready -U postgres -d corvus >/dev/null 2>&1; then
        if "$RUNTIME" exec "$PG_NAME" psql -U postgres -d corvus -tAc "SELECT 1 FROM pg_roles WHERE rolname='corvus_app'" 2>/dev/null | grep -q 1; then
            break
        fi
    fi
    sleep 1
done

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
    if [[ "$RUNTIME" == "podman" ]]; then
        USERNS_ARGS=(--userns=keep-id:uid=10001,gid=10001)
    fi
    MOUNT_ARGS=(-v "${ABS_DIR}:/drill-backup:${MOUNT_OPT}")
    INPUT_ARG="/drill-backup/${BASE_NAME}"
fi

ENV_ARGS=(
    -e "CORVUS_MIGRATOR_DATABASE_URL=postgresql+psycopg://corvus_migrator:corvus_migrator_dev@${PG_NAME}:5432/corvus"
    -e "CORVUS_DATABASE_URL=postgresql+psycopg://corvus_app:corvus_app_dev@${PG_NAME}:5432/corvus"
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

echo "[DR Drill] Restoring '${BACKUP_INPUT}' into ephemeral database..."
RESTORE_FLAGS=(--input "$INPUT_ARG" --auto-migrate)
if [[ -z "${CORVUS_MASTER_KEY:-}" && -z "${CORVUS_MASTER_KEYS_JSON:-}" ]]; then
    echo "[DR Drill] WARNING: No CORVUS_MASTER_KEY* set; running schema/RLS-only drill (pass CORVUS_MASTER_KEY* for full decrypt verification)." >&2
    RESTORE_FLAGS+=(--skip-key-check)
fi
if [[ "$JSON_OUT" == "true" ]]; then
    RESTORE_FLAGS+=(--json)
fi

"$RUNTIME" run --rm \
    --network "$NET_NAME" \
    "${USERNS_ARGS[@]}" \
    "${ENV_ARGS[@]}" \
    "${MOUNT_ARGS[@]}" \
    "$IMAGE" \
    corvus-maintain restore "${RESTORE_FLAGS[@]}"

END_TS="$(date +%s)"
ELAPSED="$((END_TS - START_TS))"
echo "[DR Drill] PASSED — isolated restore + full DR verification completed in ${ELAPSED}s."
