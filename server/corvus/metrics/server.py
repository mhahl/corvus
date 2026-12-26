"""Dedicated internal Prometheus WSGI application and threaded HTTP server."""
from __future__ import annotations

import hmac
import socket
import threading
import time
from socketserver import ThreadingMixIn
from typing import Any, Callable, Iterable
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

from prometheus_client import CollectorRegistry, exposition, multiprocess
from prometheus_client.core import CounterMetricFamily
from sqlalchemy import Engine

from corvus.audit.logger import get_logger
from corvus.config import CorvusConfig
from corvus.metrics.db_collector import CorvusPlatformCollector, create_metrics_engine
from corvus.metrics.registry import get_process_registry

_log = get_logger("corvus.metrics.server")

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store, no-cache, must-revalidate, private"),
    ("Pragma", "no-cache"),
)


def parse_bind_address(bind: str) -> tuple[str, int]:
    """Parse a host:port bind specification (IPv4, hostname, or bracketed IPv6)."""
    raw = (bind or "").strip()
    if not raw:
        raise ValueError("Metrics bind address must not be empty")

    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1 or end_bracket + 2 > len(raw) or raw[end_bracket + 1] != ":":
            raise ValueError(f"Invalid IPv6 metrics bind address: {raw!r}")
        host = raw[1:end_bracket].strip()
        port_str = raw[end_bracket + 2 :].strip()
    else:
        if raw.count(":") != 1:
            raise ValueError(f"Invalid metrics bind address (expected host:port): {raw!r}")
        host, port_str = raw.rsplit(":", 1)
        host = host.strip()
        port_str = port_str.strip()

    if not host:
        raise ValueError(f"Missing host in metrics bind address: {raw!r}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid port in metrics bind address: {raw!r}") from exc
    if port < 0 or port > 65535:
        raise ValueError(f"Metrics bind port out of range (0..65535): {port}")
    return host, port


class _ScrapeStatsCollector:
    """Thread-safe counter for internal /metrics endpoint requests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}

    def record(self, status_code: int) -> None:
        key = str(int(status_code))
        with self._lock:
            self._counts[key] = self._counts.get(key, 0) + 1

    def collect(self):
        with self._lock:
            snapshot = dict(self._counts)
        family = CounterMetricFamily(
            "corvus_metrics_scrapes",
            "Total HTTP requests handled by the Corvus internal Prometheus endpoint.",
            labels=["status"],
        )
        for status_key in sorted(snapshot):
            family.add_metric([status_key], float(snapshot[status_key]))
        yield family


class _RegistryProxyCollector:
    """Re-entrant proxy allowing a long-lived CollectorRegistry to be included in a per-scrape registry."""

    def __init__(self, target: CollectorRegistry) -> None:
        self._target = target

    def collect(self):
        return self._target.collect()


def _extract_source_ip(environ: dict[str, Any]) -> str:
    forwarded = str(environ.get("HTTP_X_FORWARDED_FOR") or "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return str(environ.get("REMOTE_ADDR") or "unknown")[:64]


def create_metrics_wsgi_app(
    config: CorvusConfig,
    *,
    engine: Engine | None = None,
    multiproc_dir: str | None = None,
    process_registry: CollectorRegistry | None = None,
    start_time: float | None = None,
) -> Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
    """Build a standalone WSGI application serving Prometheus metrics strictly at /metrics."""
    platform_collector = CorvusPlatformCollector(
        config,
        engine=engine,
        start_time=start_time if start_time is not None else time.time(),
    )
    scrape_stats = _ScrapeStatsCollector()
    effective_process_registry = (
        process_registry if process_registry is not None else get_process_registry()
    )
    expected_token = config.metrics_token or ""

    def _respond(
        start_response: Callable[..., Any],
        status_code: int,
        reason: str,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: list[tuple[str, str]] | None = None,
        head_only: bool = False,
    ) -> list[bytes]:
        headers: list[tuple[str, str]] = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            *_SECURITY_HEADERS,
        ]
        if extra_headers:
            headers.extend(extra_headers)
        start_response(f"{status_code} {reason}", headers)
        return [b""] if head_only else [body]

    def wsgi_app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD") or "GET").upper()
        path = str(environ.get("PATH_INFO") or "/")

        if path != "/metrics":
            scrape_stats.record(404)
            return _respond(start_response, 404, "Not Found", b"Not Found\n", head_only=(method == "HEAD"))

        if method not in {"GET", "HEAD"}:
            scrape_stats.record(405)
            return _respond(
                start_response,
                405,
                "Method Not Allowed",
                b"Method Not Allowed\n",
                extra_headers=[("Allow", "GET, HEAD")],
            )

        if expected_token:
            auth_header = str(environ.get("HTTP_AUTHORIZATION") or "").strip()
            provided = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
            if not provided or not hmac.compare_digest(provided, expected_token):
                scrape_stats.record(401)
                _log.warning(
                    "metrics_auth_denied",
                    source_ip=_extract_source_ip(environ),
                    reason="missing_bearer_token" if not provided else "invalid_bearer_token",
                )
                return _respond(
                    start_response,
                    401,
                    "Unauthorized",
                    b"Unauthorized\n",
                    extra_headers=[("WWW-Authenticate", 'Bearer realm="corvus-metrics"')],
                    head_only=(method == "HEAD"),
                )

        try:
            scrape_registry = CollectorRegistry()
            if multiproc_dir:
                multiprocess.MultiProcessCollector(scrape_registry, path=multiproc_dir)
            else:
                scrape_registry.register(_RegistryProxyCollector(effective_process_registry))
            scrape_registry.register(platform_collector)
            scrape_registry.register(scrape_stats)

            accept_header = str(environ.get("HTTP_ACCEPT") or "")
            encoder, content_type = exposition.choose_encoder(accept_header)
            payload = encoder(scrape_registry)
            scrape_stats.record(200)
            return _respond(
                start_response,
                200,
                "OK",
                payload,
                content_type=content_type,
                head_only=(method == "HEAD"),
            )
        except Exception as exc:
            scrape_stats.record(500)
            _log.error(
                "metrics_scrape_failed",
                error_type=type(exc).__name__,
                exc_info=True,
            )
            return _respond(
                start_response,
                500,
                "Internal Server Error",
                b"Metrics collection error\n",
                head_only=(method == "HEAD"),
            )

    return wsgi_app


class _SilentWSGIRequestHandler(WSGIRequestHandler):
    """Route stdlib WSGI request handler logs to structlog instead of raw stderr."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        _log.debug("metrics_http_access", detail=(format % args if args else format))

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        _log.warning("metrics_http_error", detail=(format % args if args else format))


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True


class _ThreadingWSGIServerV6(_ThreadingWSGIServer):
    address_family = socket.AF_INET6


class MetricsServerManager:
    """Lifecycle manager for Corvus's dedicated internal Prometheus HTTP server."""

    def __init__(
        self,
        config: CorvusConfig,
        *,
        engine: Engine | None = None,
        multiproc_dir: str | None = None,
        process_registry: CollectorRegistry | None = None,
    ) -> None:
        self._config = config
        self._external_engine = engine
        self._owned_engine: Engine | None = None
        self._multiproc_dir = multiproc_dir
        self._process_registry = process_registry
        self._httpd: _ThreadingWSGIServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def server_address(self) -> tuple[str, int] | None:
        if self._httpd is None:
            return None
        addr = self._httpd.server_address
        return str(addr[0]), int(addr[1])

    def start(self) -> tuple[str, int]:
        with self._lock:
            if self._httpd is not None:
                addr = self.server_address
                assert addr is not None
                return addr

            host, port = parse_bind_address(self._config.metrics_bind)
            server_cls = _ThreadingWSGIServerV6 if ":" in host else _ThreadingWSGIServer

            engine = self._external_engine
            if engine is None and self._config.metrics_db_stats_enabled:
                self._owned_engine = create_metrics_engine(self._config.database_url)
                engine = self._owned_engine

            wsgi_app = create_metrics_wsgi_app(
                self._config,
                engine=engine,
                multiproc_dir=self._multiproc_dir,
                process_registry=self._process_registry,
                start_time=time.time(),
            )

            try:
                httpd = server_cls((host, port), _SilentWSGIRequestHandler)
                httpd.set_app(wsgi_app)
            except Exception:
                if self._owned_engine is not None:
                    self._owned_engine.dispose()
                    self._owned_engine = None
                raise

            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="corvus-metrics-server",
                daemon=True,
            )
            thread.start()
            self._httpd = httpd
            self._thread = thread

            bound_host, bound_port = str(httpd.server_address[0]), int(httpd.server_address[1])
            return bound_host, bound_port

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            owned_engine = self._owned_engine
            self._httpd = None
            self._thread = None
            self._owned_engine = None

        if httpd is not None:
            try:
                httpd.shutdown()
            finally:
                httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        if owned_engine is not None:
            owned_engine.dispose()
