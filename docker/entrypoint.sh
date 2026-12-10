#!/usr/bin/env sh
set -eu

if [ "${CORVUS_RUN_MIGRATIONS:-false}" = "true" ]; then
    echo "Running Corvus database migrations and built-in YAML seeds..."
    flask --app corvus:create_app migrate
    flask --app corvus:create_app seed
fi

exec "$@"
