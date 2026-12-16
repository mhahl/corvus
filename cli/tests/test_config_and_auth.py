"""Unit tests for ConfigStore security, profiles, device-flow login, and logout revocation."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest

from click.testing import CliRunner

from corvus_cli.config import ConfigError, ConfigStore, ProfileConfig, normalize_vault_path, validate_server_url
from corvus_cli.main import cli


class _DeviceAuthHandler(BaseHTTPRequestHandler):
    poll_count = 0
    mode = "approve"
    revoked_ids: list[str] = []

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
        if self.path == "/api/v1/whoami":
            self._send_json(
                200,
                {
                    "subject_type": "user",
                    "subject_id": "alice@example.com",
                    "display_name": "Alice",
                    "auth_method": "pat",
                    "pat_id": "22222222-2222-2222-2222-222222222222",
                    "pat_name": "cli-login-direct",
                    "pat_expires_at": "2027-01-16T00:00:00+00:00",
                    "groups": ["admins"],
                    "effective_bindings": [],
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        _ = self._read_json()
        if self.path == "/api/v1/auth/device":
            self._send_json(
                200,
                {
                    "device_code": "devcode-123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "http://127.0.0.1/device",
                    "verification_uri_complete": "http://127.0.0.1/device?code=ABCD-EFGH",
                    "expires_in": 300,
                    "interval": 1,
                },
            )
            return
        if self.path == "/api/v1/auth/device/token":
            type(self).poll_count += 1
            if type(self).mode == "deny":
                self._send_json(400, {"error": "access_denied", "error_description": "Denied by user"})
                return
            if type(self).mode == "expire":
                self._send_json(400, {"error": "expired_token", "error_description": "Expired"})
                return
            if type(self).poll_count == 1:
                self._send_json(400, {"error": "authorization_pending", "error_description": "Waiting"})
                return
            self._send_json(
                200,
                {
                    "access_token": "corvus_pat_abc_secret123",
                    "token_type": "Bearer",
                    "pat_id": "11111111-1111-1111-1111-111111111111",
                    "pat_name": "cli-workstation",
                    "subject_id": "alice@example.com",
                    "expires_at": "2027-01-15T00:00:00+00:00",
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if self.path.startswith("/api/v1/tokens/"):
            pat_id = self.path.rsplit("/", 1)[-1]
            type(self).revoked_ids.append(pat_id)
            self._send_json(200, {"revoked": True, "personal_access_token": {"id": pat_id, "name": "cli-workstation"}})
            return
        self._send_json(404, {"error": "not_found"})


class TestConfigAndAuth(unittest.TestCase):
    def test_validate_server_url_enforces_https(self) -> None:
        self.assertEqual(validate_server_url("https://vault.example.com/"), "https://vault.example.com")
        with self.assertRaises(ConfigError):
            validate_server_url("http://vault.example.com")
        self.assertEqual(
            validate_server_url("http://127.0.0.1:8088/", allow_insecure_http=True),
            "http://127.0.0.1:8088",
        )

    def test_normalize_vault_path_and_cwd_state(self) -> None:
        self.assertEqual(normalize_vault_path(None, cwd="/prod"), "/prod")
        self.assertEqual(normalize_vault_path(".", cwd="/prod/db"), "/prod/db")
        self.assertEqual(normalize_vault_path("..", cwd="/prod/db"), "/prod")
        self.assertEqual(normalize_vault_path("..", cwd="/"), "/")
        self.assertEqual(normalize_vault_path("../staging/api", cwd="/prod/db"), "/prod/staging/api")
        self.assertEqual(normalize_vault_path("/abs/path/", cwd="/prod"), "/abs/path")

        with tempfile.TemporaryDirectory() as td:
            store = ConfigStore(Path(td) / "corvus")
            store.save_profile(ProfileConfig(name="default", url="https://vault.example.com", token="tok"))
            store.update_cwd("default", "/prod")
            store.update_cwd("default", "/prod/payments")
            prof = store.load_profile("default")
            self.assertEqual(prof.cwd, "/prod/payments")
            self.assertEqual(prof.prev_cwd, "/prod")

            # Logout clears credentials and resets cwd/prev_cwd back to '/'
            store.clear_profile_credentials("default")
            prof_cleared = store.load_profile("default")
            self.assertEqual(prof_cleared.cwd, "/")
            self.assertEqual(prof_cleared.prev_cwd, "/")

    def test_credentials_permissions_and_symlink_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_dir = Path(td) / "corvus"
            store = ConfigStore(cfg_dir)
            store.save_profile(
                ProfileConfig(name="prod", url="https://vault.example.com", token="corvus_pat_123_abc"),
                set_active=True,
            )
            self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(store.credentials_file.stat().st_mode), 0o600)

            # Loose permissions must fail closed
            os.chmod(store.credentials_file, 0o644)
            with self.assertRaises(ConfigError):
                store.list_profiles()

            # Symlink credentials must fail closed
            store.credentials_file.unlink()
            decoy = Path(td) / "decoy.toml"
            decoy.write_text("", encoding="utf-8")
            os.chmod(decoy, 0o600)
            store.credentials_file.symlink_to(decoy)
            with self.assertRaises(ConfigError):
                store.list_profiles()

    def test_device_flow_login_and_logout_revocation(self) -> None:
        _DeviceAuthHandler.poll_count = 0
        _DeviceAuthHandler.mode = "approve"
        _DeviceAuthHandler.revoked_ids = []

        server = HTTPServer(("127.0.0.1", 0), _DeviceAuthHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {"CORVUS_CONFIG_DIR": td}
                runner = CliRunner()

                # Login via device flow
                res = runner.invoke(
                    cli,
                    ["--allow-insecure-http", "login", "--url", f"http://127.0.0.1:{port}", "--profile", "dev"],
                    env=env,
                )
                self.assertEqual(res.exit_code, 0, msg=res.output)
                self.assertIn("ABCD-EFGH", res.output)
                self.assertIn("alice@example.com", res.output)

                store = ConfigStore(Path(td))
                prof = store.load_profile("dev")
                self.assertEqual(prof.token, "corvus_pat_abc_secret123")
                self.assertEqual(prof.pat_id, "11111111-1111-1111-1111-111111111111")

                # Logout revokes remote PAT and clears local token
                res_out = runner.invoke(cli, ["logout", "--profile", "dev"], env=env)
                self.assertEqual(res_out.exit_code, 0, msg=res_out.output)
                self.assertEqual(_DeviceAuthHandler.revoked_ids, ["11111111-1111-1111-1111-111111111111"])
                prof_after = store.load_profile("dev")
                self.assertEqual(prof_after.token, "")
                self.assertIsNone(prof_after.pat_id)

                # Denied device flow fails cleanly
                _DeviceAuthHandler.mode = "deny"
                res_deny = runner.invoke(
                    cli,
                    ["--allow-insecure-http", "login", "--url", f"http://127.0.0.1:{port}"],
                    env=env,
                )
                self.assertNotEqual(res_deny.exit_code, 0)
                self.assertIn("denied", res_deny.output.lower())

                # Direct token login (OpenShift-style copy login command) saves pat_id and revokes on logout
                res_tok = runner.invoke(
                    cli,
                    [
                        "--allow-insecure-http",
                        "login",
                        "--url",
                        f"http://127.0.0.1:{port}",
                        "--token",
                        "corvus_pat_direct_tok",
                    ],
                    env=env,
                )
                self.assertEqual(res_tok.exit_code, 0, msg=res_tok.output)
                self.assertIn("alice@example.com", res_tok.output)
                prof_tok = store.load_profile()
                self.assertEqual(prof_tok.pat_id, "22222222-2222-2222-2222-222222222222")
                self.assertEqual(prof_tok.pat_name, "cli-login-direct")

                res_tok_out = runner.invoke(cli, ["logout"], env=env)
                self.assertEqual(res_tok_out.exit_code, 0, msg=res_tok_out.output)
                self.assertIn("22222222-2222-2222-2222-222222222222", _DeviceAuthHandler.revoked_ids)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
