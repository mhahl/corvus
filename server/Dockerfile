# Stage 1: Build zero-CDN Sigaint Design System v3.0 CSS + vendored HTMX & @alpinejs/csp
FROM node:22-alpine AS assets
WORKDIR /build
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY frontend ./frontend
COPY corvus/templates ./corvus/templates
COPY corvus/static/js ./corvus/static/js
RUN npm run build

# Stage 2: Minimal non-root Python 3.12 runtime
FROM python:3.12-slim AS runtime

ARG INSTALL_DEV=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    FLASK_APP=corvus:create_app

WORKDIR /app

RUN groupadd --gid 10001 corvus \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home corvus

COPY pyproject.toml alembic.ini ./
COPY migrations ./migrations
COPY seeds ./seeds
COPY corvus ./corvus
COPY entrypoint.sh /usr/local/bin/corvus-entrypoint.sh

# Copy compiled zero-CDN static assets from Stage 1
COPY --from=assets /build/corvus/static/css/app.css ./corvus/static/css/app.css
COPY --from=assets /build/corvus/static/fonts ./corvus/static/fonts
COPY --from=assets /build/corvus/static/js/app.js ./corvus/static/js/app.js
COPY --from=assets /build/corvus/static/js/htmx.min.js ./corvus/static/js/htmx.min.js
COPY --from=assets /build/corvus/static/js/alpine-csp.min.js ./corvus/static/js/alpine-csp.min.js
COPY --from=assets /build/corvus/static/js/yaml-editor.min.js ./corvus/static/js/yaml-editor.min.js

RUN if [ "$INSTALL_DEV" = "true" ]; then \
        pip install --no-cache-dir ".[dev,s3]"; \
    else \
        pip install --no-cache-dir ".[s3]"; \
    fi \
    && chmod 0755 /usr/local/bin/corvus-entrypoint.sh \
    && chmod -R a+rX /app/alembic.ini /app/migrations /app/seeds \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

ENTRYPOINT ["/usr/local/bin/corvus-entrypoint.sh"]
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "4", "--threads", "2", "--access-logfile", "-", "--error-logfile", "-", "corvus:create_app()"]
