#!/usr/bin/env sh
set -eu

log_entrypoint() {
    level="$1"
    event="$2"
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    fmt="$(printf '%s' "${CORVUS_LOG_FORMAT:-json}" | tr '[:upper:]' '[:lower:]')"
    if [ "$fmt" = "console" ] || [ "$fmt" = "text" ] || [ "$fmt" = "pretty" ] || [ "$fmt" = "dev" ]; then
        printf '%s [%-7s] %s [corvus.entrypoint]\n' "$ts" "$level" "$event"
    else
        printf '{"event":"%s","logger":"corvus.entrypoint","level":"%s","timestamp":"%s"}\n' "$event" "$level" "$ts"
    fi
}

log_entrypoint "info" "container_entrypoint_started"

if [ "${CORVUS_RUN_MIGRATIONS:-false}" = "true" ]; then
    log_entrypoint "info" "running_database_migrations"
    corvus-maintain migrate
    log_entrypoint "info" "database_migrations_complete"

    log_entrypoint "info" "running_builtin_yaml_seeds"
    corvus-maintain seed
    log_entrypoint "info" "builtin_yaml_seeds_complete"
fi

exec "$@"
