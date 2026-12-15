"""Stdlib HTTPS REST client for Corvus /api/v1."""

from __future__ import annotations

import json
import ssl
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
import uuid

from corvus_cli import __version__
from corvus_cli.config import ProfileConfig, validate_server_url


class CorvusCLIError(RuntimeError):
    """Raised on Corvus API HTTP or transport failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def _qs(params: dict[str, Any]) -> str:
    filtered = {k: v for k, v in params.items() if v is not None and v != ""}
    if not filtered:
        return ""
    return "?" + urlencode(filtered, safe="/")


class CorvusAPIClient:
    """Minimal, hardened HTTPS client for all Corvus /api/v1 endpoints."""

    def __init__(
        self,
        profile: ProfileConfig,
        *,
        timeout: int = 20,
        max_retries: int = 2,
        require_token: bool = True,
    ) -> None:
        self._base_url = validate_server_url(
            profile.url,
            allow_insecure_http=profile.allow_insecure_http,
        )
        self._token = profile.token.strip()
        if require_token and not self._token:
            raise CorvusCLIError(
                f"Not authenticated for profile '{profile.name}'. Run 'corvus login' or set CORVUS_TOKEN."
            )
        self._timeout = timeout
        self._max_retries = max_retries
        self._ssl_ctx = self._build_ssl_context(profile)

    @staticmethod
    def _build_ssl_context(profile: ProfileConfig) -> ssl.SSLContext:
        if not profile.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if profile.ca_file:
            return ssl.create_default_context(cafile=profile.ca_file)
        return ssl.create_default_context()

    def request_raw(
        self,
        method: str,
        path_and_query: str,
        *,
        body: dict[str, Any] | str | None = None,
        content_type: str = "application/json",
        accept: str = "application/json",
        auth: bool = True,
    ) -> tuple[int, bytes]:
        url = f"{self._base_url}{path_and_query}"
        headers: dict[str, str] = {
            "Accept": accept,
            "User-Agent": f"corvus-cli/{__version__}",
        }
        if auth and self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        payload_bytes: bytes | None = None
        if body is not None:
            if isinstance(body, str):
                payload_bytes = body.encode("utf-8")
            else:
                payload_bytes = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = content_type

        can_retry = method.upper() in {"GET", "HEAD", "OPTIONS"}
        max_attempts = (self._max_retries + 1) if can_retry else 1
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            req = Request(url, data=payload_bytes, headers=headers, method=method.upper())
            try:
                with urlopen(req, timeout=self._timeout, context=self._ssl_ctx) as resp:
                    return int(resp.status), resp.read()
            except HTTPError as exc:
                try:
                    raw_err = exc.read().decode("utf-8", errors="replace")
                except OSError:
                    raw_err = str(exc.reason or "")
                finally:
                    exc.close()

                err_code: str | None = None
                msg = raw_err or f"HTTP {exc.code}"
                try:
                    parsed = json.loads(raw_err)
                    if isinstance(parsed, dict):
                        if "error" in parsed:
                            err_code = str(parsed["error"])
                            msg = str(parsed.get("error_description") or parsed["error"])
                except Exception:
                    pass

                if can_retry and exc.code in {502, 503, 504} and attempt < max_attempts - 1:
                    last_exc = CorvusCLIError(msg, status_code=exc.code, error_code=err_code)
                    time.sleep(0.5 * (2**attempt))
                    continue
                raise CorvusCLIError(msg, status_code=exc.code, error_code=err_code) from exc
            except URLError as exc:
                last_exc = exc
                if can_retry and attempt < max_attempts - 1:
                    time.sleep(0.5 * (2**attempt))
                    continue
                raise CorvusCLIError(f"Connection failed ({self._base_url}): {exc.reason}") from exc
            except Exception as exc:
                raise CorvusCLIError(f"Transport error: {exc}") from exc

        raise CorvusCLIError(f"Request failed after retries: {last_exc}")

    def request_json(
        self,
        method: str,
        path_and_query: str,
        *,
        body: dict[str, Any] | str | None = None,
        content_type: str = "application/json",
        auth: bool = True,
    ) -> dict[str, Any]:
        _status, raw = self.request_raw(
            method,
            path_and_query,
            body=body,
            content_type=content_type,
            accept="application/json",
            auth=auth,
        )
        if not raw:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed
        return {"items": parsed}

    # --- Device Auth & Identity ---
    def device_auth_start(self, *, client_name: str) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/auth/device", body={"client_name": client_name}, auth=False)

    def device_auth_poll(self, *, device_code: str) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/auth/device/token", body={"device_code": device_code}, auth=False)

    def whoami(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/whoami")

    # --- Discovery & Directories ---
    def tree(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/tree")

    def search(self, query: str, *, limit: int | None = None) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/search" + _qs({"q": query, "limit": limit}))

    def expiring(self, *, window: str = "all") -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/expiring" + _qs({"window": window}))

    def list_directories(self, *, prefix: str | None = None, parent_id: str | None = None) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/directories" + _qs({"prefix": prefix, "parent_id": parent_id}))

    def get_directory(self, target: str) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("GET", f"/api/v1/directories/{target}")
        return self.request_json("GET", "/api/v1/directories/by-path" + _qs({"path": target}))

    def create_directory(self, path: str, *, create_parents: bool = True) -> dict[str, Any]:
        return self.request_json(
            "POST",
            "/api/v1/directories",
            body={"path": path, "create_parents": create_parents},
        )

    def update_directory(self, target: str, body: dict[str, Any]) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("PATCH", f"/api/v1/directories/{target}", body=body)
        return self.request_json("PATCH", "/api/v1/directories/by-path" + _qs({"path": target}), body=body)

    def delete_directory(self, target: str, *, recursive: bool = False) -> dict[str, Any]:
        qs_rec = _qs({"recursive": "true" if recursive else None})
        if is_uuid(target):
            return self.request_json("DELETE", f"/api/v1/directories/{target}" + qs_rec)
        return self.request_json(
            "DELETE",
            "/api/v1/directories/by-path" + _qs({"path": target, "recursive": "true" if recursive else None}),
        )

    # --- Secrets ---
    def list_secrets(
        self,
        *,
        prefix: str | None = None,
        secret_type: str | None = None,
        selector: str | None = None,
        parent_id: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        return self.request_json(
            "GET",
            "/api/v1/secrets"
            + _qs(
                {
                    "prefix": prefix,
                    "secret_type": secret_type,
                    "selector": selector,
                    "parent_id": parent_id,
                    "limit": limit,
                    "offset": offset,
                }
            ),
        )

    def get_secret(self, target: str) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("GET", f"/api/v1/secrets/{target}")
        return self.request_json("GET", "/api/v1/secrets/by-path" + _qs({"path": target}))

    def resolve_secret_id(self, target: str) -> str:
        if is_uuid(target):
            return target.strip()
        meta = self.get_secret(target)
        return str(meta["id"])

    def get_secret_value(
        self,
        target: str,
        *,
        version: int | None = None,
        field: str | None = None,
    ) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json(
                "GET",
                f"/api/v1/secrets/{target}/value" + _qs({"version": version, "field": field}),
            )
        return self.request_json(
            "GET",
            "/api/v1/secrets/by-path/value" + _qs({"path": target, "version": version, "field": field}),
        )

    def create_secret(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/secrets", body=body)

    def put_secret(
        self,
        target: str,
        body: dict[str, Any],
        *,
        create: bool = False,
        create_parents: bool = False,
        skip_unchanged: bool = False,
    ) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json(
                "PUT",
                f"/api/v1/secrets/{target}" + _qs({"skip_unchanged": "true" if skip_unchanged else None}),
                body=body,
            )
        return self.request_json(
            "PUT",
            "/api/v1/secrets/by-path"
            + _qs(
                {
                    "path": target,
                    "create": "true" if create else None,
                    "create_parents": "true" if create_parents else None,
                    "skip_unchanged": "true" if skip_unchanged else None,
                }
            ),
            body=body,
        )

    def patch_secret(self, target: str, body: dict[str, Any]) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("PATCH", f"/api/v1/secrets/{target}", body=body)
        return self.request_json("PATCH", "/api/v1/secrets/by-path" + _qs({"path": target}), body=body)

    def duplicate_secret(self, target: str, body: dict[str, Any]) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("POST", f"/api/v1/secrets/{target}/duplicate", body=body)
        return self.request_json("POST", "/api/v1/secrets/by-path/duplicate" + _qs({"path": target}), body=body)

    def update_secret_metadata(self, target: str, body: dict[str, Any], *, merge: bool = False) -> dict[str, Any]:
        method = "PATCH" if merge else "PUT"
        if is_uuid(target):
            return self.request_json(method, f"/api/v1/secrets/{target}/metadata", body=body)
        return self.request_json(method, "/api/v1/secrets/by-path/metadata" + _qs({"path": target}), body=body)

    def update_secret_expiry(self, target: str, body: dict[str, Any]) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("PUT", f"/api/v1/secrets/{target}/expiry", body=body)
        return self.request_json("PUT", "/api/v1/secrets/by-path/expiry" + _qs({"path": target}), body=body)

    def delete_secret(self, target: str) -> dict[str, Any]:
        if is_uuid(target):
            return self.request_json("DELETE", f"/api/v1/secrets/{target}")
        return self.request_json("DELETE", "/api/v1/secrets/by-path" + _qs({"path": target}))

    def list_secret_versions(self, target: str) -> dict[str, Any]:
        sid = self.resolve_secret_id(target)
        return self.request_json("GET", f"/api/v1/secrets/{sid}/versions")

    def get_secret_version(self, target: str, version: int) -> dict[str, Any]:
        sid = self.resolve_secret_id(target)
        return self.request_json("GET", f"/api/v1/secrets/{sid}/versions/{version}")

    def diff_secret_versions(
        self,
        target: str,
        version: int,
        *,
        target_version: int | None = None,
        reveal: bool = False,
    ) -> dict[str, Any]:
        sid = self.resolve_secret_id(target)
        return self.request_json(
            "GET",
            f"/api/v1/secrets/{sid}/versions/{version}/diff"
            + _qs({"target": target_version, "reveal": "true" if reveal else None}),
        )

    def restore_secret_version(self, target: str, version: int, *, change_note: str | None = None) -> dict[str, Any]:
        sid = self.resolve_secret_id(target)
        body = {"change_note": change_note} if change_note else {}
        return self.request_json("POST", f"/api/v1/secrets/{sid}/versions/{version}/restore", body=body)

    def get_secret_yaml(self, target: str, *, unredact: bool = False) -> str:
        sid = self.resolve_secret_id(target)
        data = self.request_json(
            "GET",
            f"/api/v1/secrets/{sid}/yaml" + _qs({"unredact": "true" if unredact else None}),
        )
        return str(data.get("yaml") or "")

    def apply_secret_yaml(
        self,
        target: str,
        yaml_text: str,
        *,
        dry_run: bool = False,
        change_note: str | None = None,
    ) -> dict[str, Any]:
        sid = self.resolve_secret_id(target)
        body: dict[str, Any] = {"yaml": yaml_text, "dry_run": dry_run}
        if change_note:
            body["change_note"] = change_note
        return self.request_json("POST", f"/api/v1/secrets/{sid}/yaml", body=body)

    # --- Trash ---
    def list_trash(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/trash")

    def restore_trash(self, node_id: str) -> dict[str, Any]:
        return self.request_json("POST", f"/api/v1/trash/{node_id}/restore", body={})

    def purge_trash_item(self, node_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/trash/{node_id}")

    def empty_trash(self) -> dict[str, Any]:
        return self.request_json("DELETE", "/api/v1/trash")

    # --- Access & Identity ---
    def list_groups(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/groups")

    def list_roles(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/roles")

    def get_role(self, role_id: str) -> dict[str, Any]:
        return self.request_json("GET", f"/api/v1/roles/{role_id}")

    def create_role(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/roles", body=body)

    def update_role(self, role_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("PUT", f"/api/v1/roles/{role_id}", body=body)

    def delete_role(self, role_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/roles/{role_id}")

    def list_bindings(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/role-bindings")

    def get_binding(self, binding_id: str) -> dict[str, Any]:
        return self.request_json("GET", f"/api/v1/role-bindings/{binding_id}")

    def create_binding(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/role-bindings", body=body)

    def update_binding(self, binding_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("PUT", f"/api/v1/role-bindings/{binding_id}", body=body)

    def delete_binding(self, binding_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/role-bindings/{binding_id}")

    def list_machine_accounts(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/machine-accounts")

    def get_machine_account(self, ma_id: str) -> dict[str, Any]:
        return self.request_json("GET", f"/api/v1/machine-accounts/{ma_id}")

    def create_machine_account(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/machine-accounts", body=body)

    def update_machine_account(self, ma_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("PATCH", f"/api/v1/machine-accounts/{ma_id}", body=body)

    def rotate_machine_account(self, ma_id: str, *, expires_days: int | None = None) -> dict[str, Any]:
        body = {"expires_days": expires_days} if expires_days is not None else {}
        return self.request_json("POST", f"/api/v1/machine-accounts/{ma_id}/rotate", body=body)

    def delete_machine_account(self, ma_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/machine-accounts/{ma_id}")

    def list_tokens(self, *, include_revoked: bool = False) -> dict[str, Any]:
        return self.request_json(
            "GET",
            "/api/v1/tokens" + _qs({"include_revoked": "true" if include_revoked else None}),
        )

    def create_token(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/tokens", body=body)

    def revoke_token(self, pat_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/tokens/{pat_id}")

    # --- Platform ---
    def list_secret_types(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/secret-types")

    def get_secret_type(self, id_or_name: str) -> dict[str, Any]:
        return self.request_json("GET", f"/api/v1/secret-types/{id_or_name}")

    def create_secret_type(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/secret-types", body=body)

    def update_secret_type(self, type_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("PUT", f"/api/v1/secret-types/{type_id}", body=body)

    def delete_secret_type(self, type_id: str) -> dict[str, Any]:
        return self.request_json("DELETE", f"/api/v1/secret-types/{type_id}")

    def list_audit(self, params: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/audit" + _qs(params))

    def export_audit_csv(self, params: dict[str, Any]) -> str:
        full_params = dict(params)
        full_params["format"] = "csv"
        _st, raw = self.request_raw("GET", "/api/v1/audit" + _qs(full_params), accept="text/csv")
        return raw.decode("utf-8", errors="replace")

    def export_yaml(self) -> str:
        data = self.request_json("GET", "/api/v1/yaml")
        return str(data.get("yaml") or "")

    def apply_yaml(self, yaml_text: str, *, dry_run: bool = False) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/yaml", body={"yaml": yaml_text, "dry_run": dry_run})

    def get_platform_settings(self) -> dict[str, Any]:
        return self.request_json("GET", "/api/v1/settings/platform")

    def update_platform_settings(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request_json("PUT", "/api/v1/settings/platform", body=body)

    def reset_platform_settings(self) -> dict[str, Any]:
        return self.request_json("POST", "/api/v1/settings/platform/reset", body={})
