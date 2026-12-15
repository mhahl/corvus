from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from corvus_agent.client import CorvusClient
from corvus_agent.config import AccountConfig, load_config, render_example_config
from corvus_agent.os_backend.base import OSBackend, UserInfo
from corvus_agent.rotator import collect_status, run_rotation
from corvus_agent.state import StateStore


class FakeOSBackend(OSBackend):
    platform_name = "linux"

    def __init__(self) -> None:
        self.passwords: dict[str, str] = {}
        self.ssh_keys: dict[str, dict[str, str | None]] = {}
        self.ensured_users: list[str] = []

    def user_exists(self, username: str) -> bool:
        return True

    def get_user_info(self, username: str) -> UserInfo:
        return UserInfo(username=username, uid=0, gid=0, home_dir="/root", shell="/bin/bash")

    def ensure_user(self, account: AccountConfig) -> UserInfo:
        self.ensured_users.append(account.username)
        return self.get_user_info(account.username)

    def set_password(self, username: str, password: str) -> None:
        self.passwords[username] = password

    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ed25519",
    ) -> None:
        self.ssh_keys[account.username] = {
            "public_key": public_key,
            "private_key": private_key,
            "key_type": key_type,
        }

    def check_prerequisites(self) -> list[str]:
        return []


class _MockCorvusState:
    def __init__(self) -> None:
        self.secrets: dict[str, dict] = {}
        self.fail_writes = False


def _make_handler(state: _MockCorvusState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/v1/whoami":
                self._send_json(
                    200,
                    {
                        "subject_type": "machine_account",
                        "subject_id": "ma-host01",
                        "auth_method": "machine_account",
                        "effective_bindings": [{"role_name": "corvus-agent"}],
                    },
                )
                return

            qs = parse_qs(parsed.query)
            secret_path = (qs.get("path") or [""])[0]
            if parsed.path == "/api/v1/secrets/by-path":
                sec = state.secrets.get(secret_path)
                if not sec:
                    self._send_json(404, {"error": "Secret not found"})
                    return
                self._send_json(200, sec["meta"])
                return

            if parsed.path == "/api/v1/secrets/by-path/value":
                sec = state.secrets.get(secret_path)
                if not sec:
                    self._send_json(404, {"error": "Secret not found"})
                    return
                self._send_json(
                    200,
                    {
                        "id": sec["meta"]["id"],
                        "path": secret_path,
                        "secret_type": sec["meta"]["secret_type"],
                        "version": sec["meta"]["current_version"],
                        "data": sec["data"],
                        "labels": sec["meta"]["labels"],
                    },
                )
                return

            self._send_json(404, {"error": "Unknown path"})

        def do_PUT(self) -> None:  # noqa: N802
            if state.fail_writes:
                self._send_json(500, {"error": "Simulated vault failure"})
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            secret_path = (qs.get("path") or [""])[0]
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))

            existing = state.secrets.get(secret_path)
            next_ver = (existing["meta"]["current_version"] + 1) if existing else 1
            meta = {
                "id": "00000000-0000-0000-0000-000000000001",
                "path": secret_path,
                "secret_type": body.get("secret_type", "account"),
                "current_version": next_ver,
                "expires_at": body.get("expires_at"),
                "expired": False,
                "days_remaining": 7,
                "labels": body.get("labels") or {},
            }
            state.secrets[secret_path] = {"meta": meta, "data": body["data"]}
            self._send_json(
                200 if existing else 201,
                {"created": existing is None, "secret": meta, "version": {"version": next_ver}},
            )

    return Handler


class TestRotatorAndClient(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_state = _MockCorvusState()
        self.server = HTTPServer(("127.0.0.1", 0), _make_handler(self.mock_state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_push_rotation_escrow_first_and_skip_when_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            state_dir = Path(tmp) / "state"
            cfg_text = (
                render_example_config(url=self.url, token="corvus_ma_12345678_secret")
                .replace('state_dir = "/var/lib/corvus-agent"', f'state_dir = "{state_dir}"')
                .replace("verify_tls = true", "verify_tls = false\nallow_insecure_http = true")
            )
            cfg_path.write_text(cfg_text)
            os.chmod(cfg_path, 0o600)

            cfg = load_config(cfg_path)
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend()
            store = StateStore(cfg.rotation.state_dir)

            # 1. Initial push rotation creates secrets in Corvus and updates local OS
            res1 = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res1], ["rotated", "rotated"])
            self.assertIn("root", backend.passwords)
            self.assertIn("root", backend.ssh_keys)

            pw_path = cfg.resolve_password_path(cfg.accounts[0])
            ssh_path = cfg.resolve_ssh_path(cfg.accounts[0])
            self.assertEqual(self.mock_state.secrets[pw_path]["data"]["password"], backend.passwords["root"])
            self.assertEqual(self.mock_state.secrets[ssh_path]["data"]["public_key"], backend.ssh_keys["root"]["public_key"])

            # 2. Second run without force skips because expiry is 7 days away
            res2 = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res2], ["skipped", "skipped"])

            # 3. Status collection shows v1 local and remote
            status = collect_status(cfg, client, store)
            self.assertEqual(status[0]["password"]["local_applied_version"], 1)
            self.assertEqual(status[0]["password"]["remote_version"], 1)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_zero_lockout_aborts_os_change_when_corvus_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            state_dir = Path(tmp) / "state"
            cfg_text = (
                render_example_config(url=self.url, token="corvus_ma_12345678_secret")
                .replace('state_dir = "/var/lib/corvus-agent"', f'state_dir = "{state_dir}"')
                .replace("verify_tls = true", "verify_tls = false\nallow_insecure_http = true")
            )
            cfg_path.write_text(cfg_text)
            os.chmod(cfg_path, 0o600)

            cfg = load_config(cfg_path)
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend()
            store = StateStore(cfg.rotation.state_dir)

            self.mock_state.fail_writes = True
            res = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res], ["error", "error"])
            # OS credentials must NEVER be modified if Corvus escrow failed
            self.assertEqual(backend.passwords, {})
            self.assertEqual(backend.ssh_keys, {})

    def test_pull_mode_syncs_from_corvus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            state_dir = Path(tmp) / "state"
            cfg_path.write_text(
                f"""
[corvus]
url = "{self.url}"
allow_insecure_http = true
token = "corvus_pat_12345678_secret"

[rotation]
state_dir = "{state_dir}"

[[accounts]]
username = "deploy"
mode = "pull"
rotate_password = true
rotate_ssh_key = true
"""
            )
            os.chmod(cfg_path, 0o600)
            cfg = load_config(cfg_path)
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend()
            store = StateStore(cfg.rotation.state_dir)

            pw_path = cfg.resolve_password_path(cfg.accounts[0])
            ssh_path = cfg.resolve_ssh_path(cfg.accounts[0])
            future_exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
            self.mock_state.secrets[pw_path] = {
                "meta": {
                    "id": "1",
                    "path": pw_path,
                    "secret_type": "account",
                    "current_version": 3,
                    "expires_at": future_exp,
                    "expired": False,
                    "days_remaining": 30,
                    "labels": {},
                },
                "data": {"username": "deploy", "password": "PulledPassword!123"},
            }
            self.mock_state.secrets[ssh_path] = {
                "meta": {
                    "id": "2",
                    "path": ssh_path,
                    "secret_type": "ssh-key",
                    "current_version": 5,
                    "expires_at": future_exp,
                    "expired": False,
                    "days_remaining": 30,
                    "labels": {},
                },
                "data": {"key_type": "ed25519", "public_key": "ssh-ed25519 AAAA_PULLED deploy@corvus", "private_key": "PRIV"},
            }

            res = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res], ["synced", "synced"])
            self.assertEqual(backend.passwords["deploy"], "PulledPassword!123")
            self.assertEqual(backend.ssh_keys["deploy"]["public_key"], "ssh-ed25519 AAAA_PULLED deploy@corvus")
