"""Pure-stdlib push-only HTTPS REST client for Corvus /api/v1."""

from __future__ import annotations

from dataclasses import dataclass
import json
import ssl
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from corvus_agent import __version__
from corvus_agent.config import CorvusConnectionConfig


class CorvusAPIError(RuntimeError):
    """Raised on Corvus API HTTP or transport errors."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class WhoAmIResult:
    subject_type: str
    subject_id: str
    auth_method: str
    effective_bindings: list[dict[str, Any]]


@dataclass(frozen=True)
class SecretMeta:
    id: str
    path: str
    secret_type: str | None
    current_version: int
    expires_at: str | None
    expired: bool
    days_remaining: int | None
    labels: dict[str, str]


@dataclass(frozen=True)
class UpsertResult:
    created: bool
    id: str
    path: str
    version: int
    expires_at: str | None


class CorvusClient:
    """Minimal, hardened push-only HTTP/HTTPS client for Corvus /api/v1."""

    def __init__(self, config: CorvusConnectionConfig, *, max_retries: int = 2) -> None:
        self._base_url = config.url.rstrip("/")
        self._token = config.token
        self._timeout = config.timeout_seconds
        self._max_retries = max_retries
        self._ssl_ctx = self._build_ssl_context(config)

    @staticmethod
    def _build_ssl_context(config: CorvusConnectionConfig) -> ssl.SSLContext:
        if not config.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if config.ca_file:
            return ssl.create_default_context(cafile=config.ca_file)
        return ssl.create_default_context()

    @staticmethod
    def _retry_delay(exc: HTTPError, attempt: int) -> float:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        if retry_after:
            try:
                return min(30.0, max(0.5, float(retry_after.strip())))
            except ValueError:
                pass
        return 0.5 * (2**attempt)

    def _request_json(self, method: str, path_and_query: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        url = f"{self._base_url}{path_and_query}"
        payload_bytes: bytes | None = None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": f"corvus-agent/{__version__}",
        }
        if body is not None:
            payload_bytes = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_exc: Exception | None = None
        can_retry = method.upper() in {"GET", "HEAD", "OPTIONS"}
        max_attempts = (self._max_retries + 1) if can_retry else 1
        for attempt in range(max_attempts):
            req = Request(url, data=payload_bytes, headers=headers, method=method)
            try:
                with urlopen(req, timeout=self._timeout, context=self._ssl_ctx) as resp:
                    status = int(resp.status)
                    raw = resp.read().decode("utf-8")
                    data = json.loads(raw) if raw else {}
                    return status, data
            except HTTPError as exc:
                try:
                    raw_err = exc.read().decode("utf-8", errors="replace")
                except OSError:
                    raw_err = str(exc.reason or "")
                finally:
                    exc.close()
                msg = raw_err
                try:
                    parsed = json.loads(raw_err)
                    if isinstance(parsed, dict) and "error" in parsed:
                        msg = str(parsed["error"])
                except Exception:
                    pass
                if can_retry and exc.code in {429, 502, 503, 504} and attempt < max_attempts - 1:
                    last_exc = CorvusAPIError(f"HTTP {exc.code}: {msg}", status_code=exc.code)
                    time.sleep(self._retry_delay(exc, attempt))
                    continue
                raise CorvusAPIError(
                    f"Corvus API {method} {path_and_query} failed ({exc.code}): {msg}",
                    status_code=exc.code,
                ) from exc
            except URLError as exc:
                last_exc = exc
                if can_retry and attempt < max_attempts - 1:
                    time.sleep(0.5 * (2**attempt))
                    continue
                raise CorvusAPIError(f"Failed to connect to Corvus at {self._base_url}: {exc.reason}") from exc
            except Exception as exc:
                raise CorvusAPIError(f"Unexpected transport error calling Corvus: {exc}") from exc

        raise CorvusAPIError(f"Corvus API request failed after retries: {last_exc}")

    def whoami(self) -> WhoAmIResult:
        _status, data = self._request_json("GET", "/api/v1/whoami")
        return WhoAmIResult(
            subject_type=str(data.get("subject_type", "")),
            subject_id=str(data.get("subject_id", "")),
            auth_method=str(data.get("auth_method", "")),
            effective_bindings=list(data.get("effective_bindings") or []),
        )

    def get_secret_metadata(self, path: str) -> SecretMeta | None:
        encoded = quote(path, safe="/")
        try:
            _status, data = self._request_json("GET", f"/api/v1/secrets/by-path?path={encoded}")
        except CorvusAPIError as exc:
            if exc.status_code == 404:
                return None
            raise
        return SecretMeta(
            id=str(data["id"]),
            path=str(data["path"]),
            secret_type=data.get("secret_type"),
            current_version=int(data["current_version"]),
            expires_at=data.get("expires_at"),
            expired=bool(data.get("expired", False)),
            days_remaining=data.get("days_remaining"),
            labels=dict(data.get("labels") or {}),
        )

    def upsert_secret(
        self,
        *,
        path: str,
        secret_type: str,
        data: dict[str, Any],
        expires_at: str | None,
        labels: dict[str, str],
        change_note: str,
        create_parents: bool = True,
    ) -> UpsertResult:
        encoded = quote(path, safe="/")
        body: dict[str, Any] = {
            "secret_type": secret_type,
            "data": data,
            "labels": labels,
            "change_note": change_note,
            "create_parents": create_parents,
        }
        if expires_at is not None:
            body["expires_at"] = expires_at
        status, resp = self._request_json("PUT", f"/api/v1/secrets/by-path?path={encoded}&create=true", body=body)
        secret_obj = resp.get("secret") or {}
        version_obj = resp.get("version") or {}
        version_num = int(version_obj.get("version") or secret_obj.get("current_version") or 1)
        return UpsertResult(
            created=bool(resp.get("created", status == 201)),
            id=str(secret_obj.get("id", "")),
            path=str(secret_obj.get("path", path)),
            version=version_num,
            expires_at=secret_obj.get("expires_at"),
        )

    def update_secret_metadata(self, path: str, labels: dict[str, str]) -> dict[str, Any]:
        """Update secret metadata labels in-place without creating a new encrypted version."""
        encoded = quote(path, safe="/")
        _status, resp = self._request_json(
            "PUT",
            f"/api/v1/secrets/by-path/metadata?path={encoded}",
            body={"labels": labels},
        )
        return resp


def _binding_covers_path(scope_path: str | None, target_path: str) -> bool:
    if not scope_path or scope_path == "/":
        return True
    norm_scope = scope_path.rstrip("/")
    norm_target = target_path.rstrip("/")
    return norm_target == norm_scope or norm_target.startswith(norm_scope + "/")


def _bindings_allow(
    effective_bindings: list[dict[str, Any]],
    *,
    target_path: str,
    resource: str,
    verb: str,
) -> bool:
    for binding in effective_bindings:
        if not isinstance(binding, dict):
            continue
        if not _binding_covers_path(binding.get("scope_path"), target_path):
            continue
        for rule in binding.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            resources = set(rule.get("resources") or [])
            verbs = set(rule.get("verbs") or [])
            if ("*" in resources or resource in resources) and ("*" in verbs or verb in verbs):
                return True
    return False


def _parent_dir(path: str) -> str:
    stripped = path.rstrip("/")
    if "/" not in stripped or stripped == "":
        return "/"
    parent = stripped.rsplit("/", 1)[0]
    return parent or "/"


def verify_rbac_bindings(cfg: Any, who: WhoAmIResult) -> list[str]:
    """Verify /api/v1/whoami effective_bindings cover push-only verbs and parent directory creation."""
    errors: list[str] = []
    required_secret_verbs = ("get", "create", "update")
    for account in cfg.accounts:
        paths: list[str] = []
        if account.rotate_password:
            paths.append(cfg.resolve_vault_path(account, "login"))
        if account.rotate_ssh_key:
            paths.append(cfg.resolve_vault_path(account, "ssh"))

        for path in paths:
            missing_sec = [
                verb
                for verb in required_secret_verbs
                if not _bindings_allow(
                    who.effective_bindings,
                    target_path=path,
                    resource="secrets",
                    verb=verb,
                )
            ]
            if missing_sec:
                errors.append(
                    f"Account '{account.username}' missing secrets:{','.join(missing_sec)} on '{path}'"
                )

            parent = _parent_dir(path)
            if parent != "/" and not _bindings_allow(
                who.effective_bindings,
                target_path=parent,
                resource="directories",
                verb="create",
            ):
                errors.append(
                    f"Account '{account.username}' missing directories:create on '{parent}' (required to auto-create parent folders)"
                )
    return errors


def verify_rbac_warnings(cfg: Any, who: WhoAmIResult) -> list[str]:
    """Emit least-privilege advisory warnings for overly broad scopes or unnecessary decrypt/delete verbs."""
    warnings: list[str] = []
    seen: set[str] = set()
    base_path = cfg.resolve_base_path()

    for binding in who.effective_bindings:
        if not isinstance(binding, dict):
            continue
        scope = (binding.get("scope_path") or "/").rstrip("/") or "/"
        role_name = str(binding.get("role_name") or "unknown")
        if scope in {"/", "/servers"}:
            msg = (
                f"Binding for role '{role_name}' is scoped broadly to '{scope}'; "
                f"prefer scoping per-host to '{base_path}'."
            )
            if msg not in seen:
                seen.add(msg)
                warnings.append(msg)

        for rule in binding.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            resources = set(rule.get("resources") or [])
            verbs = set(rule.get("verbs") or [])
            if "*" in resources or "secrets" in resources:
                excess = sorted(v for v in ("read_secret_value", "delete", "purge", "*") if v in verbs)
                if excess:
                    msg = (
                        f"Role '{role_name}' grants unneeded secrets:{','.join(excess)}; "
                        "push-only corvus-agent should use the least-privilege 'secret-escrow' role."
                    )
                    if msg not in seen:
                        seen.add(msg)
                        warnings.append(msg)
    return warnings
