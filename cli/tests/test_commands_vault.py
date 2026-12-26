"""CLI command tests for secrets, directories, browsing, and trash."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import tempfile
import threading
import unittest
from urllib.parse import urlparse

from click.testing import CliRunner

from corvus_cli.main import cli


SECRET_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
DIR_UUID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


class _VaultMockHandler(BaseHTTPRequestHandler):
    calls: list[tuple[str, str]] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _send_json(self, status: int, body: dict[str, object]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        type(self).calls.append(("GET", self.path))
        if parsed.path == "/api/v1/tree":
            self._send_json(
                200,
                {
                    "items": [
                        {
                            "id": DIR_UUID,
                            "name": "prod",
                            "path": "/prod",
                            "node_type": "directory",
                            "children": [
                                {
                                    "id": SECRET_UUID,
                                    "name": "db",
                                    "path": "/prod/db",
                                    "node_type": "secret",
                                    "current_version": 2,
                                }
                            ],
                        }
                    ]
                },
            )
            return
        if parsed.path == "/api/v1/search":
            self._send_json(200, {"results": [{"kind": "secret", "path": "/prod/db", "secret_type": "kv", "id": SECRET_UUID}]})
            return
        if parsed.path == "/api/v1/expiring":
            self._send_json(
                200,
                {
                    "window": "30",
                    "count": 1,
                    "secrets": [
                        {
                            "path": "/prod/db",
                            "secret_type": "kv",
                            "expiry_status": "expiring",
                            "expires_at": "2027-01-01",
                            "days_remaining": 10,
                        }
                    ],
                },
            )
            return
        if parsed.path == "/api/v1/secrets":
            self._send_json(
                200,
                {
                    "count": 1,
                    "secrets": [
                        {
                            "id": SECRET_UUID,
                            "path": "/prod/db",
                            "secret_type": "kv",
                            "current_version": 2,
                            "expiry_status": "none",
                            "labels": {"env": "prod"},
                        }
                    ],
                },
            )
            return
        if parsed.path in {"/api/v1/secrets/by-path", f"/api/v1/secrets/{SECRET_UUID}"}:
            self._send_json(
                200,
                {
                    "id": SECRET_UUID,
                    "path": "/prod/db",
                    "secret_type": "kv",
                    "current_version": 2,
                    "labels": {"env": "prod"},
                    "fields": [{"id": "password", "type": "password", "secret": True}],
                },
            )
            return
        if parsed.path in {"/api/v1/secrets/by-path/value", f"/api/v1/secrets/{SECRET_UUID}/value"}:
            if "field=password" in parsed.query:
                self._send_json(200, {"id": SECRET_UUID, "path": "/prod/db", "version": 2, "field": "password", "value": "top-secret"})
                return
            self._send_json(
                200,
                {
                    "id": SECRET_UUID,
                    "path": "/prod/db",
                    "secret_type": "kv",
                    "version": 2,
                    "data": {"password": "top-secret"},
                },
            )
            return
        if parsed.path == f"/api/v1/secrets/{SECRET_UUID}/versions":
            self._send_json(200, {"id": SECRET_UUID, "versions": [{"version": 2, "created_by": "alice", "change_note": "rotated"}]})
            return
        if parsed.path == f"/api/v1/secrets/{SECRET_UUID}/versions/1/diff":
            self._send_json(
                200,
                {
                    "path": "/prod/db",
                    "source_version": {"version": 1},
                    "target_version": {"version": 2},
                    "changed_count": 1,
                    "rows": [{"field": "password", "status": "changed", "old_value": "[REDACTED]", "new_value": "[REDACTED]"}],
                },
            )
            return
        if parsed.path == f"/api/v1/secrets/{SECRET_UUID}/yaml":
            self._send_json(200, {"yaml": "kind: Secret\nname: db\n"})
            return
        if parsed.path == "/api/v1/directories":
            self._send_json(200, {"directories": [{"id": DIR_UUID, "path": "/prod", "created_at": "2026-01-01"}]})
            return
        if parsed.path == "/api/v1/directories/by-path":
            if "path=/missing" in parsed.query:
                self._send_json(404, {"error": "Directory not found"})
                return
            self._send_json(
                200,
                {
                    "id": DIR_UUID,
                    "path": "/prod",
                    "children": [
                        {"id": DIR_UUID, "name": "sub", "path": "/prod/sub", "node_type": "directory"},
                        {
                            "id": SECRET_UUID,
                            "name": "db",
                            "path": "/prod/db",
                            "node_type": "secret",
                            "secret_type": "kv",
                            "current_version": 2,
                            "expiry_status": "none",
                            "labels": {"env": "prod"},
                        },
                    ],
                },
            )
            return
        if parsed.path == "/api/v1/trash":
            self._send_json(200, {"items": [{"id": SECRET_UUID, "node_type": "secret", "path": "/prod/old", "deleted_by": "alice"}]})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        _ = self._read_json()
        parsed = urlparse(self.path)
        type(self).calls.append(("POST", self.path))
        if parsed.path == "/api/v1/secrets":
            self._send_json(201, {"secret": {"id": SECRET_UUID, "path": "/prod/new", "current_version": 1}})
            return
        if parsed.path == "/api/v1/secrets/by-path/duplicate":
            self._send_json(201, {"secret": {"id": SECRET_UUID, "path": "/prod/db-copy", "current_version": 1}})
            return
        if parsed.path == f"/api/v1/secrets/{SECRET_UUID}/versions/1/restore":
            self._send_json(201, {"restored_from": 1, "version": {"version": 3}})
            return
        if parsed.path == f"/api/v1/secrets/{SECRET_UUID}/yaml":
            self._send_json(200, {"path": "/prod/db", "has_changes": True, "new_version": 3})
            return
        if parsed.path == "/api/v1/directories":
            self._send_json(201, {"created": True, "directory": {"id": DIR_UUID, "path": "/prod/sub"}})
            return
        if parsed.path == f"/api/v1/trash/{SECRET_UUID}/restore":
            self._send_json(200, {"restored": True, "path": "/prod/old", "count": 1})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        _ = self._read_json()
        parsed = urlparse(self.path)
        type(self).calls.append(("PUT", self.path))
        if parsed.path == "/api/v1/secrets/by-path":
            self._send_json(200, {"created": False, "secret": {"id": SECRET_UUID, "path": "/prod/db", "current_version": 3}})
            return
        if parsed.path == "/api/v1/secrets/by-path/metadata":
            self._send_json(200, {"path": "/prod/db", "labels": {"env": "prod", "tier": "db"}})
            return
        if parsed.path == "/api/v1/secrets/by-path/expiry":
            self._send_json(200, {"path": "/prod/db", "expires_at": "2027-01-01T00:00:00+00:00", "expiry_status": "active"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:  # noqa: N802
        _ = self._read_json()
        parsed = urlparse(self.path)
        type(self).calls.append(("PATCH", self.path))
        if parsed.path == "/api/v1/secrets/by-path":
            self._send_json(200, {"secret": {"id": SECRET_UUID, "path": "/staging/db"}})
            return
        if parsed.path == "/api/v1/directories/by-path":
            self._send_json(200, {"directory": {"id": DIR_UUID, "path": "/prod-renamed"}})
            return
        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        type(self).calls.append(("DELETE", self.path))
        if parsed.path == "/api/v1/secrets/by-path":
            self._send_json(200, {"deleted": True, "path": "/prod/db"})
            return
        if parsed.path == "/api/v1/directories/by-path":
            self._send_json(200, {"deleted": True, "path": "/prod", "deleted_count": 2})
            return
        if parsed.path == f"/api/v1/trash/{SECRET_UUID}":
            self._send_json(200, {"purged": True, "path": "/prod/old"})
            return
        if parsed.path == "/api/v1/trash":
            self._send_json(200, {"purged_count": 1})
            return
        self._send_json(404, {"error": "not_found"})


class TestVaultCommands(unittest.TestCase):
    def setUp(self) -> None:
        _VaultMockHandler.calls = []
        self.server = HTTPServer(("127.0.0.1", 0), _VaultMockHandler)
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

    def test_get_is_masked_by_default_and_reveals_explicitly(self) -> None:
        r_masked = self._invoke("get", "/prod/db")
        self.assertEqual(r_masked.exit_code, 0, msg=r_masked.output)
        self.assertIn("[REDACTED]", r_masked.output)
        self.assertNotIn("top-secret", r_masked.output)

        r_field = self._invoke("get", "/prod/db", "--field", "password", "--raw")
        self.assertEqual(r_field.exit_code, 0, msg=r_field.output)
        self.assertEqual(r_field.output, "top-secret")

        r_reveal = self._invoke("-o", "json", "get", "/prod/db", "--reveal")
        self.assertEqual(r_reveal.exit_code, 0, msg=r_reveal.output)
        self.assertEqual(json.loads(r_reveal.output)["data"]["password"], "top-secret")

    def test_navigation_cd_pwd_ls_and_relative_secret_commands(self) -> None:
        self.assertEqual(self._invoke("pwd").output.strip(), "/")
        r_root_ls = self._invoke("ls")
        self.assertEqual(r_root_ls.exit_code, 0, msg=r_root_ls.output)
        self.assertIn("prod/", r_root_ls.output)

        # cd to missing dir fails when verified
        r_bad = self._invoke("cd", "/missing")
        self.assertNotEqual(r_bad.exit_code, 0)

        # cd into prod, inspect pwd, ls, relative get, cp, mv, rm, mkdir
        r_cd = self._invoke("cd", "prod")
        self.assertEqual(r_cd.exit_code, 0, msg=r_cd.output)
        self.assertEqual(self._invoke("pwd").output.strip(), "/prod")

        r_ls = self._invoke("ls")
        self.assertEqual(r_ls.exit_code, 0, msg=r_ls.output)
        self.assertIn("sub/", r_ls.output)
        self.assertIn("db", r_ls.output)

        r_ls_long = self._invoke("ls", "-l")
        self.assertEqual(r_ls_long.exit_code, 0, msg=r_ls_long.output)
        self.assertIn("env=prod", r_ls_long.output)

        r_ls_rec = self._invoke("ls", "-R")
        self.assertEqual(r_ls_rec.exit_code, 0, msg=r_ls_rec.output)
        self.assertIn("/prod/db", r_ls_rec.output)

        # Relative get, create, cp, mv, rm, mkdir while inside /prod
        r_rel_get = self._invoke("get", "db", "--field", "password", "--raw")
        self.assertEqual(r_rel_get.exit_code, 0, msg=r_rel_get.output)
        self.assertEqual(r_rel_get.output, "top-secret")

        for cmd in [
            ("create", "new", "-f", "password=abc"),
            ("cp", "db", "db-copy"),
            ("mv", "db", "../staging/db"),
            ("rm", "db", "-y"),
            ("mkdir", "sub"),
            ("tree",),
        ]:
            res = self._invoke(*cmd)
            self.assertEqual(res.exit_code, 0, msg=f"Relative command {cmd} failed: {res.output}")

        # cd .. returns to / and cd - switches back to /prod
        self.assertEqual(self._invoke("cd", "..").output.strip(), "/")
        self.assertEqual(self._invoke("pwd").output.strip(), "/")
        self.assertEqual(self._invoke("cd", "-").output.strip(), "/prod")

    def test_vault_browsing_secrets_dirs_and_trash(self) -> None:
        for cmd in [
            ("tree",),
            ("ls", "/prod"),
            ("search", "db"),
            ("expiring", "--window", "30"),
            ("dir", "list"),
            ("dir", "get", "/prod"),
            ("dir", "create", "/prod/sub"),
            ("dir", "move", "/prod", "--name", "prod-renamed"),
            ("dir", "delete", "/prod", "-r", "-y"),
            ("secret", "create", "/prod/new", "-f", "password=abc"),
            ("set", "/prod/db", "-f", "password=xyz", "--note", "rotate"),
            ("secret", "move", "/prod/db", "--to", "/staging"),
            ("secret", "duplicate", "/prod/db", "--name", "db-copy"),
            ("secret", "metadata", "/prod/db", "--set", "tier=db"),
            ("secret", "expiry", "/prod/db", "--set", "2027-01-01T00:00:00Z"),
            ("secret", "expiry", "/prod/db", "--now"),
            ("secret", "expiry", "/prod/db", "--clear"),
            ("secret", "versions", "/prod/db"),
            ("secret", "diff", "/prod/db", "1", "--against", "2"),
            ("secret", "restore", "/prod/db", "1"),
            ("secret", "yaml", "get", "/prod/db"),
            ("secret", "delete", "/prod/db", "-y"),
            ("trash", "list"),
            ("trash", "restore", SECRET_UUID),
            ("trash", "purge", SECRET_UUID, "-y"),
            ("trash", "empty", "-y"),
        ]:
            res = self._invoke(*cmd)
            self.assertEqual(res.exit_code, 0, msg=f"Command {cmd} failed: {res.output}")

        # Mutual exclusivity check on secret expiry flags
        bad_exp = self._invoke("secret", "expiry", "/prod/db", "--now", "--clear")
        self.assertNotEqual(bad_exp.exit_code, 0)
        self.assertIn("Specify exactly one of", bad_exp.output)


if __name__ == "__main__":
    unittest.main()
