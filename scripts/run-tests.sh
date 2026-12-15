#!/usr/bin/env bash
set -euo pipefail

RUNTIME="${CONTAINER_RUNTIME:-podman}"
NET_NAME="corvus-test-net-$$"
PG_NAME="corvus-test-pg-$$"

cleanup() {
    "$RUNTIME" rm -f "$PG_NAME" >/dev/null 2>&1 || true
    "$RUNTIME" network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$RUNTIME" network create "$NET_NAME" >/dev/null
"$RUNTIME" run -d \
    --name "$PG_NAME" \
    --network "$NET_NAME" \
    -e POSTGRES_DB=corvus \
    -e POSTGRES_USER=postgres \
    -e POSTGRES_PASSWORD=postgres_dev_password \
    -v "$(pwd)/deploy/compose/init-db.sql:/docker-entrypoint-initdb.d/01-init-db.sql:ro,Z" \
    docker.io/library/postgres:16-alpine >/dev/null

echo "Waiting for PostgreSQL 16 to become ready..."
for _ in $(seq 1 30); do
    if "$RUNTIME" exec "$PG_NAME" pg_isready -U postgres -d corvus >/dev/null 2>&1; then
        # Wait until init-db.sql has created corvus_app role
        if "$RUNTIME" exec "$PG_NAME" psql -U postgres -d corvus -tAc "SELECT 1 FROM pg_roles WHERE rolname='corvus_app'" 2>/dev/null | grep -q 1; then
            break
        fi
    fi
    sleep 1
done

"$RUNTIME" run --rm \
    --network "$NET_NAME" \
    -e CORVUS_TEST_DATABASE_URL="postgresql+psycopg://corvus_app:corvus_app_dev@${PG_NAME}:5432/corvus" \
    -e CORVUS_TEST_MIGRATOR_URL="postgresql+psycopg://corvus_migrator:corvus_migrator_dev@${PG_NAME}:5432/corvus" \
    -v "$(pwd)/server/tests:/app/tests:ro,Z" \
    localhost/corvus:dev \
    pytest -v
