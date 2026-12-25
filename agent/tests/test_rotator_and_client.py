from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from corvus_agent.client import CorvusClient
from corvus_agent.config import AccountConfig, load_config, render_example_config
from corvus_agent.os_backend.base import OSBackend, OSBackendError, UserInfo
from corvus_agent.rotator import collect_status, run_rotation
from corvus_agent.state import StateStore


class FakeOSBackend(OSBackend):
    platform_name = "linux"

    def __init__(self, *, fail_set_password: bool = False) -> None:
        self.fail_set_password = fail_set_password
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
        if self.fail_set_password:
            raise OSBackendError("Simulated chpasswd failure")
        self.passwords[username] = password

    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ecdsa",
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
        self.upsert_calls = 0
        self.metadata_updates: list[tuple[str, dict[str, str]]] = []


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
                        "effective_bindings": [{"role_name": "secret-escrow"}],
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

            self._send_json(404, {"error": "Unknown path"})

        def do_PUT(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            secret_path = (qs.get("path") or [""])[0]
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))

            if parsed.path == "/api/v1/secrets/by-path/metadata":
                sec = state.secrets.get(secret_path)
                if not sec:
                    self._send_json(404, {"error": "Secret not found"})
                    return
                labels = dict(body.get("labels") or {})
                sec["meta"]["labels"] = labels
                state.metadata_updates.append((secret_path, labels))
                self._send_json(
                    200,
                    {
                        "id": sec["meta"]["id"],
                        "path": secret_path,
                        "current_version": sec["meta"]["current_version"],
                        "labels": labels,
                    },
                )
                return

            if state.fail_writes:
                self._send_json(500, {"error": "Simulated vault failure"})
                return

            state.upsert_calls += 1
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
                "labels": dict(body.get("labels") or {}),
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

    def _write_cfg(self, tmp: str, *, extra_cfg: str = "") -> Path:
        cfg_path = Path(tmp) / "config.toml"
        state_dir = Path(tmp) / "state"
        cfg_text = (
            render_example_config(url=self.url, token="corvus_ma_12345678_secret")
            .replace('state_dir = "/var/lib/corvus-agent"', f'state_dir = "{state_dir}"')
            .replace("verify_tls = true", "verify_tls = false\nallow_insecure_http = true")
        )
        if extra_cfg:
            cfg_text += "\n" + extra_cfg
        cfg_path.write_text(cfg_text)
        os.chmod(cfg_path, 0o600)
        return cfg_path

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_push_rotation_two_phase_metadata_and_skip_when_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(self._write_cfg(tmp))
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend()
            store = StateStore(cfg.rotation.state_dir)

            # 1. Initial push rotation escrows (pending-apply), applies OS, confirms (applied)
            res1 = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res1], ["rotated", "rotated"])
            self.assertIn("root", backend.passwords)
            self.assertIn("root", backend.ssh_keys)

            pw_path = cfg.resolve_password_path(cfg.accounts[0])
            ssh_path = cfg.resolve_ssh_path(cfg.accounts[0])
            self.assertEqual(self.mock_state.secrets[pw_path]["data"]["password"], backend.passwords["root"])
            self.assertEqual(self.mock_state.secrets[ssh_path]["data"]["public_key"], backend.ssh_keys["root"]["public_key"])
            self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["labels"]["agent-status"], "applied")
            self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["labels"]["agent-applied-version"], "v1")
            self.assertEqual(self.mock_state.secrets[ssh_path]["meta"]["labels"]["agent-status"], "applied")
            self.assertEqual(self.mock_state.secrets[ssh_path]["meta"]["labels"]["agent-applied-version"], "v1")

            # 2. Second run without force skips because expiry is 7 days away
            res2 = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res2], ["skipped", "skipped"])

            # 3. Manual edit in Corvus (current_version -> 2, not expired) does NOT get clobbered
            self.mock_state.secrets[pw_path]["meta"]["current_version"] = 2
            res3 = run_rotation(cfg, client, backend, store, credential_filter="password")
            self.assertEqual([r.action for r in res3], ["skipped"])
            self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["current_version"], 2)

            # Status flags the version mismatch cleanly
            status = collect_status(cfg, client, store)
            self.assertEqual(status[0]["password"]["local_applied_version"], 1)
            self.assertEqual(status[0]["password"]["remote_version"], 2)
            self.assertTrue(status[0]["password"]["remote_version_mismatch"])

            # Offline status works without contacting Corvus
            offline = collect_status(cfg, None, store, offline=True)
            self.assertEqual(offline[0]["password"]["local_applied_version"], 1)
            self.assertIsNone(offline[0]["password"]["remote_version"])

            # 4. Expiring the secret triggers immediate password-only rotation
            self.mock_state.secrets[pw_path]["meta"]["expired"] = True
            self.mock_state.secrets[pw_path]["meta"]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
            res4 = run_rotation(cfg, client, backend, store, credential_filter="password")
            self.assertEqual([r.action for r in res4], ["rotated"])
            self.assertEqual(res4[0].reason, "secret_expired")
            self.assertEqual(res4[0].version, 3)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_zero_lockout_aborts_os_change_when_corvus_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(self._write_cfg(tmp))
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend()
            store = StateStore(cfg.rotation.state_dir)

            self.mock_state.fail_writes = True
            res = run_rotation(cfg, client, backend, store)
            self.assertEqual([r.action for r in res], ["error", "error"])
            self.assertEqual(backend.passwords, {})
            self.assertEqual(backend.ssh_keys, {})

    def test_failure_circuit_breaker_marks_apply_failed_and_pauses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(self._write_cfg(tmp))
            client = CorvusClient(cfg.corvus, max_retries=0)
            backend = FakeOSBackend(fail_set_password=True)
            store = StateStore(cfg.rotation.state_dir)
            pw_path = cfg.resolve_password_path(cfg.accounts[0])

            t0 = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc)
            # Fail 3 times (max_consecutive_failures=3)
            for i in range(3):
                res = run_rotation(cfg, client, backend, store, credential_filter="password", now=t0 + timedelta(minutes=i))
                self.assertEqual(res[0].action, "error")
                self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["labels"]["agent-status"], "apply-failed")
                self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["labels"]["agent-applied-version"], "none")
            self.assertEqual(self.mock_state.upsert_calls, 3)

            # 4th attempt within backoff window skips with failure_backoff (no new version burned!)
            res4 = run_rotation(cfg, client, backend, store, credential_filter="password", now=t0 + timedelta(minutes=15))
            self.assertEqual(res4[0].action, "skipped")
            self.assertEqual(res4[0].reason, "failure_backoff")
            self.assertEqual(self.mock_state.upsert_calls, 3)

            # Once host is fixed, --force overrides backoff, applies, and resets failure count
            backend.fail_set_password = False
            res5 = run_rotation(
                cfg, client, backend, store, credential_filter="password", force=True, now=t0 + timedelta(minutes=20)
            )
            self.assertEqual(res5[0].action, "rotated")
            self.assertEqual(self.mock_state.secrets[pw_path]["meta"]["labels"]["agent-status"], "applied")
            self.assertEqual(store.load()["root"].password_consecutive_failures, 0)
