#!/usr/bin/env bash
set -euo pipefail

RUNTIME="${CONTAINER_RUNTIME:-podman}"
NET="corvus-dev-net"
VOL="corvus-dev-pgdata"

cmd="${1:-up}"

down_stack() {
    "$RUNTIME" rm -f corvus-oauth2-proxy corvus-app corvus-oidc corvus-dex corvus-postgres >/dev/null 2>&1 || true
    "$RUNTIME" network rm "$NET" >/dev/null 2>&1 || true
    echo "Corvus local stack stopped."
}

up_stack() {
    down_stack >/dev/null 2>&1 || true

    "$RUNTIME" network create "$NET" >/dev/null
    "$RUNTIME" volume exists "$VOL" >/dev/null 2>&1 || "$RUNTIME" volume create "$VOL" >/dev/null

    echo "Starting PostgreSQL 16 (corvus-postgres)..."
    "$RUNTIME" run -d \
        --name corvus-postgres \
        --network "$NET" \
        --network-alias postgres \
        -e POSTGRES_DB=corvus \
        -e POSTGRES_USER=postgres \
        -e POSTGRES_PASSWORD=postgres_dev_password \
        -v "${VOL}:/var/lib/postgresql/data:Z" \
        -v "$(pwd)/deploy/compose/init-db.sql:/docker-entrypoint-initdb.d/01-init-db.sql:ro,Z" \
        docker.io/library/postgres:16-alpine >/dev/null

    for _ in $(seq 1 30); do
        if "$RUNTIME" exec corvus-postgres pg_isready -U postgres -d corvus >/dev/null 2>&1; then
            if "$RUNTIME" exec corvus-postgres psql -U postgres -d corvus -tAc "SELECT 1 FROM pg_roles WHERE rolname='corvus_app'" 2>/dev/null | grep -q 1; then
                break
            fi
        fi
        sleep 1
    done

    echo "Starting Local Dev OIDC Provider (corvus-oidc on :5556 with groups claims)..."
    "$RUNTIME" run -d \
        --name corvus-oidc \
        --network "$NET" \
        --network-alias oidc \
        -p 5556:5556 \
        -v "$(pwd)/deploy/compose/dev/dev_oidc.py:/app/dev_oidc.py:ro,Z" \
        localhost/corvus:dev \
        python3 /app/dev_oidc.py >/dev/null

    CORVUS_HOST_PORT="${CORVUS_PORT:-8088}"
    CORVUS_METRICS_HOST_PORT="${CORVUS_METRICS_PORT:-9090}"
    echo "Starting Corvus Flask App (corvus-app on 127.0.0.1:${CORVUS_HOST_PORT}, metrics on 127.0.0.1:${CORVUS_METRICS_HOST_PORT})..."
    "$RUNTIME" run -d \
        --name corvus-app \
        --network "$NET" \
        --network-alias corvus \
        -p "127.0.0.1:${CORVUS_HOST_PORT}:8080" \
        -p "127.0.0.1:${CORVUS_METRICS_HOST_PORT}:9090" \
        -e CORVUS_ENV=development \
        -e CORVUS_RUN_MIGRATIONS=true \
        -e CORVUS_DATABASE_URL="postgresql+psycopg://corvus_app:corvus_app_dev@postgres:5432/corvus" \
        -e CORVUS_MIGRATOR_DATABASE_URL="postgresql+psycopg://corvus_migrator:corvus_migrator_dev@postgres:5432/corvus" \
        -e CORVUS_FLASK_SECRET_KEY="dev-flask-session-secret-change-in-production" \
        -e CORVUS_PROXY_SECRET="dev-proxy-secret-change-in-production" \
        -e CORVUS_REQUIRE_PROXY_SECRET=true \
        -e CORVUS_MASTER_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" \
        -e CORVUS_BOOTSTRAP_ADMIN_GROUP=admins \
        -e CORVUS_BOOTSTRAP_ADMIN_USER=admin@corvus.local \
        -e CORVUS_CSRF_COOKIE_SECURE=false \
        -e CORVUS_LOG_LEVEL=INFO \
        localhost/corvus:dev >/dev/null

    for _ in $(seq 1 30); do
        if "$RUNTIME" exec corvus-app python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done

    echo "Starting oauth2-proxy (corvus-oauth2-proxy on :4180)..."
    "$RUNTIME" run -d \
        --name corvus-oauth2-proxy \
        --network "$NET" \
        -p 4180:4180 \
        -v "$(pwd)/deploy/compose/dev/oauth2-proxy-alpha.yaml:/etc/oauth2-proxy/alpha.yaml:ro,Z" \
        quay.io/oauth2-proxy/oauth2-proxy:v7.15.6 \
        --alpha-config=/etc/oauth2-proxy/alpha.yaml \
        --cookie-secret=OQINaROshtE9TcZkNAm-5dNP83e95a3D_a_b2c3d4e5= \
        --cookie-secure=false \
        --email-domain=* \
        --redirect-url=http://localhost:4180/oauth2/callback \
        --skip-provider-button=true \
        --skip-auth-route="^/api/v1/" \
        --skip-auth-route="^/healthz$" >/dev/null

    "$RUNTIME" ps --filter "name=corvus-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
}

reload_app() {
    "$RUNTIME" rm -f corvus-app >/dev/null 2>&1 || true
    CORVUS_HOST_PORT="${CORVUS_PORT:-8088}"
    CORVUS_METRICS_HOST_PORT="${CORVUS_METRICS_PORT:-9090}"
    "$RUNTIME" run -d \
        --name corvus-app \
        --network "$NET" \
        --network-alias corvus \
        -p "127.0.0.1:${CORVUS_HOST_PORT}:8080" \
        -p "127.0.0.1:${CORVUS_METRICS_HOST_PORT}:9090" \
        -e CORVUS_ENV=development \
        -e CORVUS_RUN_MIGRATIONS=true \
        -e CORVUS_DATABASE_URL="postgresql+psycopg://corvus_app:corvus_app_dev@postgres:5432/corvus" \
        -e CORVUS_MIGRATOR_DATABASE_URL="postgresql+psycopg://corvus_migrator:corvus_migrator_dev@postgres:5432/corvus" \
        -e CORVUS_FLASK_SECRET_KEY="dev-flask-session-secret-change-in-production" \
        -e CORVUS_PROXY_SECRET="dev-proxy-secret-change-in-production" \
        -e CORVUS_REQUIRE_PROXY_SECRET=true \
        -e CORVUS_MASTER_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" \
        -e CORVUS_BOOTSTRAP_ADMIN_GROUP=admins \
        -e CORVUS_BOOTSTRAP_ADMIN_USER=admin@corvus.local \
        -e CORVUS_CSRF_COOKIE_SECURE=false \
        -e CORVUS_LOG_LEVEL=INFO \
        localhost/corvus:dev >/dev/null
    for _ in $(seq 1 30); do
        if "$RUNTIME" exec corvus-app python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    "$RUNTIME" ps --filter "name=corvus-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
}

case "$cmd" in
    up) up_stack ;;
    down) down_stack ;;
    reload-app) reload_app ;;
    status) "$RUNTIME" ps --filter "name=corvus-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" ;;
    logs) "$RUNTIME" logs --tail 50 "${2:-corvus-app}" ;;
    *) echo "Usage: $0 {up|down|reload-app|status|logs [container]}"; exit 1 ;;
esac
