"""CLI command tests for RBAC, machine accounts, tokens, secret types, audit, YAML, settings, and config."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import urlparse

from click.testing import CliRunner

from corvus_cli.main import cli


OBJ_UUID = "cccccccc-cccc-cccc-cccc-cccccccccccc"


class _AdminMockHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _send_bytes(self, status: int, data: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, body: dict[str, object]) -> None:
        self._send_bytes(status, json.dumps(body).encode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/v1/whoami":
            self._send_json(
                200,
                {
                    "subject_type": "user",
                    "subject_id": "admin@corvus.local",
                    "display_name": "Admin",
                    "auth_method": "pat",
                    "groups": ["admins"],
                    "effective_bindings": [
                        {"binding_name": "bootstrap-admin", "role_name": "cluster-admin", "role_scope": "global", "scope_path": "/"}
                    ],
                },
            )
            return
        if parsed.path == "/api/v1/groups":
            self._send_json(200, {"groups": [{"name": "admins", "members": [{"subject_id": "admin@corvus.local"}]}]})
            return
        if parsed.path == "/api/v1/roles":
            self._send_json(200, {"roles": [{"id": OBJ_UUID, "name": "reader", "scope": "directory", "is_builtin": True, "rules": []}]})
            return
        if parsed.path == f"/api/v1/roles/{OBJ_UUID}":
            self._send_json(200, {"id": OBJ_UUID, "name": "reader", "scope": "directory", "is_builtin": False, "rules": []})
            return
        if parsed.path == "/api/v1/role-bindings":
            self._send_json(
                200,
                {"role_bindings": [{"id": OBJ_UUID, "name": "dev-bind", "role_name": "reader", "scope_path": "/", "subjects": []}]},
            )
            return
        if parsed.path == f"/api/v1/role-bindings/{OBJ_UUID}":
            self._send_json(200, {"id": OBJ_UUID, "name": "dev-bind", "role_name": "reader", "scope_path": "/", "subjects": []})
            return
        if parsed.path == "/api/v1/machine-accounts":
            self._send_json(200, {"machine_accounts": [{"id": OBJ_UUID, "name": "eso-prod", "enabled": True, "token_prefix": "abc"}]})
            return
        if parsed.path == f"/api/v1/machine-accounts/{OBJ_UUID}":
            self._send_json(200, {"id": OBJ_UUID, "name": "eso-prod", "enabled": True})
            return
        if parsed.path == "/api/v1/tokens":
            self._send_json(200, {"tokens": [{"id": OBJ_UUID, "name": "cli", "token_prefix": "xyz", "revoked_at": None}]})
            return
        if parsed.path == "/api/v1/secret-types":
            self._send_json(200, {"secret_types": [{"id": OBJ_UUID, "name": "kv", "display_name": "Key Value", "is_builtin": True}]})
            return
        if parsed.path == "/api/v1/secret-types/kv":
            self._send_json(200, {"id": OBJ_UUID, "name": "kv", "display_name": "Key Value", "is_builtin": True, "schema_spec": {}})
            return
        if parsed.path == "/api/v1/audit":
            if "format=csv" in parsed.query:
                self._send_bytes(200, b"id,action\n1,read\n", content_type="text/csv")
                return
            self._send_json(
                200,
                {
                    "total": 1,
                    "items": [
                        {
                            "id": 1,
                            "actor_type": "user",
                            "actor_id": "admin",
                            "action": "read",
                            "resource_type": "secrets",
                            "status": "allow",
                        }
                    ],
                },
            )
            return
        if parsed.path == "/api/v1/yaml":
            self._send_json(200, {"yaml": "apiVersion: corvus.io/v1alpha1\nkind: Role\n"})
            return
        if parsed.path == "/api/v1/settings/platform":
            self._send_json(200, {"settings": {"app_name": "Corvus", "env_banner_text": ""}})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        _ = self._read_json()
        parsed = urlparse(self.path)
        if parsed.path == "/api/v1/roles":
            self._send_json(201, {"created": True, "role": {"id": OBJ_UUID, "name": "custom-role"}})
            return
        if parsed.path == "/api/v1/role-bindings":
            self._send_json(201, {"created": True, "role_binding": {"id": OBJ_UUID, "name": "custom-bind"}})
            return
        if parsed.path == "/api/v1/machine-accounts":
            self._send_json(201, {"machine_account": {"id": OBJ_UUID, "name": "eso-prod"}, "token": "corvus_ma_abc_123"})
            return
        if parsed.path == f"/api/v1/machine-accounts/{OBJ_UUID}/rotate":
            self._send_json(200, {"machine_account": {"id": OBJ_UUID, "name": "eso-prod"}, "token": "corvus_ma_def_456"})
            return
        if parsed.path == "/api/v1/tokens":
            self._send_json(201, {"personal_access_token": {"id": OBJ_UUID, "name": "ci"}, "token": "corvus_pat_abc_123"})
            return
        if parsed.path == "/api/v1/secret-types":
            self._send_json(201, {"secret_type": {"id": OBJ_UUID, "name": "custom-st"}})
            return
        if parsed.path == "/api/v1/yaml":
            self._send_json(
                200,
                {
                    "dry_run": True,
                    "count": 1,
                    "results": [{"kind": "Role", "name": "r1", "action": "update", "dry_run": True}],
                },
            )
            return
        if parsed.path == "/api/v1/settings/platform/reset":
            self._send_json(200, {"reset": True, "settings": {"app_name": "Corvus"}})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        _ = self._read_json()
        parsed = urlparse(self.path)
        if parsed.path == f"/api/v1/roles/{OBJ_UUID}":
            self._send_json(200, {"role": {"id": OBJ_UUID, "name": "custom-role"}})
            return
        if parsed.path == f"/api/v1/role-bindings/{OBJ_UUID}":
            self._send_json(200, {"role_binding": {"id": OBJ_UUID, "name": "custom-bind"}})
            return
        if parsed.path == f"/api/v1/secret-types/{OBJ_UUID}":
            self._send_json(200, {"secret_type": {"id": OBJ_UUID, "name": "custom-st"}})
            return
        if parsed.path == "/api/v1/settings/platform":
            self._send_json(200, {"settings": {"app_name": "Secret Server"}})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:  # noqa: N802
        body = self._read_json()
        if self.path == f"/api/v1/machine-accounts/{OBJ_UUID}":
            self._send_json(200, {"machine_account": {"id": OBJ_UUID, "name": "eso-prod", "enabled": body.get("enabled", True)}})
            return
        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json(
            200,
            {
                "deleted": True,
                "revoked": True,
                "id": OBJ_UUID,
                "name": "deleted-item",
                "personal_access_token": {"id": OBJ_UUID, "name": "ci"},
            },
        )


class TestAdminCommands(unittest.TestCase):
    def setUp(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _AdminMockHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {
            "CORVUS_CONFIG_DIR": self.tmp.name,
            "CORVUS_URL": f"http://127.0.0.1:{self.port}",
            "CORVUS_TOKEN": "corvus_pat_mock_secret",
            "CORVUS_ALLOW_INSECURE_HTTP": "1",
        }
        self.runner = CliRunner()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def _invoke(self, *args: str):
        return self.runner.invoke(cli, list(args), env=self.env)

    def test_access_and_platform_commands(self) -> None:
        rules_file = Path(self.tmp.name) / "rules.json"
        rules_file.write_text(json.dumps([{"resources": ["secrets"], "verbs": ["read"]}]), encoding="utf-8")

        st_file = Path(self.tmp.name) / "st.json"
        st_file.write_text(
            json.dumps({"name": "custom-st", "display_name": "Custom", "schema_spec": {"inputs": {"fields": []}}}),
            encoding="utf-8",
        )

        yaml_file = Path(self.tmp.name) / "manifest.yaml"
        yaml_file.write_text("apiVersion: corvus.io/v1alpha1\nkind: Role\n", encoding="utf-8")

        for cmd in [
            ("whoami",),
            ("token", "list"),
            ("token", "create", "--name", "ci"),
            ("token", "revoke", OBJ_UUID, "-y"),
            ("adm", "group", "list"),
            ("adm", "role", "list"),
            ("adm", "role", "get", OBJ_UUID),
            ("adm", "role", "create", "--name", "custom-role", "--rules-file", str(rules_file)),
            ("adm", "role", "update", OBJ_UUID, "--description", "updated"),
            ("adm", "role", "delete", OBJ_UUID, "-y"),
            ("adm", "binding", "list"),
            ("adm", "binding", "get", OBJ_UUID),
            ("adm", "binding", "create", "--name", "custom-bind", "--role", "reader", "--subject", "Group:devs"),
            ("adm", "binding", "update", OBJ_UUID, "--scope-path", "/"),
            ("adm", "binding", "delete", OBJ_UUID, "-y"),
            ("adm", "ma", "list"),
            ("adm", "ma", "get", OBJ_UUID),
            ("adm", "ma", "create", "--name", "eso-prod"),
            ("adm", "ma", "update", OBJ_UUID, "--description", "prod"),
            ("adm", "ma", "disable", OBJ_UUID),
            ("adm", "ma", "enable", OBJ_UUID),
            ("adm", "ma", "rotate", OBJ_UUID),
            ("adm", "ma", "delete", OBJ_UUID, "-y"),
            ("adm", "st", "list"),
            ("adm", "st", "get", "kv"),
            ("adm", "st", "create", "-f", str(st_file)),
            ("adm", "st", "update", OBJ_UUID, "--display-name", "Updated"),
            ("adm", "st", "delete", OBJ_UUID, "-y"),
            ("adm", "audit", "list", "--action", "read"),
            ("adm", "audit", "export", "--format", "csv"),
            ("adm", "yaml", "export"),
            ("adm", "yaml", "apply", "-f", str(yaml_file), "--dry-run"),
            ("adm", "settings", "get"),
            ("adm", "settings", "set", "--app-name", "Secret Server"),
            ("adm", "settings", "reset", "-y"),
            ("config", "set", "--url", f"http://127.0.0.1:{self.port}", "--allow-insecure-http"),
            ("config", "show"),
            ("config", "list-profiles"),
            ("completion", "bash"),
        ]:
            res = self._invoke(*cmd)
            self.assertEqual(res.exit_code, 0, msg=f"Command {cmd} failed: {res.output}")

        # Verify top-level admin commands were moved into 'corvus adm'
        self.assertNotEqual(self._invoke("settings", "get").exit_code, 0)
        self.assertNotEqual(self._invoke("role", "list").exit_code, 0)


if __name__ == "__main__":
    unittest.main()
