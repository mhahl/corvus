#!/usr/bin/env sh
set -eu

if [ "${CORVUS_RUN_MIGRATIONS:-false}" = "true" ]; then
    echo "Running Corvus database migrations and built-in YAML seeds..."
    corvus-maintain migrate
    corvus-maintain seed
fi

exec "$@"
