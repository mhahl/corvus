"""Tests for agent hardening: TLS/permissions, label sanitization, pre-escrow checks, retries, and RBAC preflight."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest

from corvus_agent.cli import main as cli_main
from corvus_agent.client import (
    CorvusAPIError,
    CorvusClient,
    WhoAmIResult,
    verify_rbac_bindings,
    verify_rbac_warnings,
)
from corvus_agent.config import (
    AccountConfig,
    ConfigError,
    CorvusConnectionConfig,
    load_config,
    render_example_config,
)
from corvus_agent.os_backend.base import OSBackend, OSBackendError, UserInfo
from corvus_agent.os_backend.ssh_files import validate_user_ssh_paths
from corvus_agent.rotator import run_rotation, sanitize_k8s_label_value
from corvus_agent.state import StateStore


class _CountingOSBackend(OSBackend):
    platform_name = "linux"

    def __init__(self, *, fail_ensure: bool = False, fail_ssh_validate: bool = False) -> None:
        self.fail_ensure = fail_ensure
        self.fail_ssh_validate = fail_ssh_validate
        self.passwords: dict[str, str] = {}
        self.ssh_keys: dict[str, str] = {}

    def user_exists(self, username: str) -> bool:
        return not self.fail_ensure

    def get_user_info(self, username: str) -> UserInfo:
        return UserInfo(username=username, uid=1000, gid=1000, home_dir="/tmp", shell="/bin/bash")

    def ensure_user(self, account: AccountConfig) -> UserInfo:
        if self.fail_ensure:
            raise OSBackendError(f"User '{account.username}' missing")
        return self.get_user_info(account.username)

    def validate_ssh_paths(self, account: AccountConfig) -> None:
        if self.fail_ssh_validate:
            raise OSBackendError("Refusing to follow symlink for .ssh directory")

    def set_password(self, username: str, password: str) -> None:
        self.passwords[username] = password

    def apply_ssh_keys(
        self,
        account: AccountConfig,
        *,
        public_key: str,
        private_key: str | None = None,
        key_type: str = "ecdsa",
    ) -> None:
        self.ssh_keys[account.username] = public_key

    def check_prerequisites(self) -> list[str]:
        return []


class TestAgentHardening(unittest.TestCase):
    def test_rejects_http_url_without_opt_in_and_rejects_0640_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(render_example_config(url="http://127.0.0.1:8080", token="corvus_ma_12345678_secret"))
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

            # Opt-in allows http://
            cfg_path.write_text(
                render_example_config(url="http://127.0.0.1:8080", token="corvus_ma_12345678_secret").replace(
                    "verify_tls = true", "verify_tls = false\nallow_insecure_http = true"
                )
            )
            os.chmod(cfg_path, 0o600)
            loaded = load_config(cfg_path)
            self.assertTrue(loaded.corvus.allow_insecure_http)

            # Group-readable 0640 must be rejected
            os.chmod(cfg_path, 0o640)
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

            # Symlink config must be rejected
            os.chmod(cfg_path, 0o600)
            link_path = Path(tmp) / "link.toml"
            link_path.symlink_to(cfg_path)
            with self.assertRaises(ConfigError):
                load_config(link_path)

    def test_sanitize_k8s_label_value(self) -> None:
        self.assertEqual(sanitize_k8s_label_value("_svc-account$"), "svc-account")
        self.assertEqual(sanitize_k8s_label_value("---"), "unknown")
        long_host = "a" * 80
        self.assertEqual(len(sanitize_k8s_label_value(long_host)), 63)

    def test_validate_user_ssh_paths_rejects_symlink_before_escrow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            target = Path(tmp) / "outside"
            target.mkdir()
            (home / ".ssh").symlink_to(target)
            user = UserInfo(username="bob", uid=os.getuid(), gid=os.getgid(), home_dir=str(home), shell="/bin/sh")
            with self.assertRaises(OSBackendError):
                validate_user_ssh_paths(user)

    def test_pre_escrow_os_failure_does_not_call_upsert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            state_dir = Path(tmp) / "state"
            cfg_text = render_example_config(url="https://corvus.example.com", token="corvus_ma_12345678_secret").replace(
                'state_dir = "/var/lib/corvus-agent"', f'state_dir = "{state_dir}"'
            )
            cfg_path.write_text(cfg_text)
            os.chmod(cfg_path, 0o600)
            cfg = load_config(cfg_path)

            class _SpyClient:
                def __init__(self) -> None:
                    self.upserts = 0

                def get_secret_metadata(self, path: str):
                    return None

                def upsert_secret(self, **kwargs):
                    self.upserts += 1
                    raise AssertionError("upsert_secret must not be called when pre-escrow OS checks fail")

            spy = _SpyClient()
            backend = _CountingOSBackend(fail_ensure=True)
            store = StateStore(state_dir)
            results = run_rotation(cfg, spy, backend, store)  # type: ignore[arg-type]
            self.assertEqual([r.action for r in results], ["error", "error"])
            self.assertEqual(spy.upserts, 0)

            if shutil.which("ssh-keygen"):
                spy2 = _SpyClient()
                backend2 = _CountingOSBackend(fail_ensure=False, fail_ssh_validate=True)
                cfg_ssh_only = Path(tmp) / "ssh.toml"
                cfg_ssh_only.write_text(
                    f"""
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"
[rotation]
state_dir = "{state_dir}"
[[accounts]]
username = "root"
mode = "push"
rotate_password = false
rotate_ssh_key = true
"""
                )
                os.chmod(cfg_ssh_only, 0o600)
                res2 = run_rotation(load_config(cfg_ssh_only), spy2, backend2, store)  # type: ignore[arg-type]
                self.assertEqual([r.action for r in res2], ["error"])
                self.assertEqual(spy2.upserts, 0)

    def test_client_retries_get_on_429_and_503_but_never_retries_put(self) -> None:
        counts = {"GET": 0, "PUT": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                counts["GET"] += 1
                if counts["GET"] == 1:
                    err_body = b'{"error":"rate limited"}'
                    self.send_response(429)
                    self.send_header("Retry-After", "0")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    self.wfile.write(err_body)
                    return
                body = json.dumps(
                    {
                        "subject_type": "machine_account",
                        "subject_id": "ma1",
                        "auth_method": "ma",
                        "effective_bindings": [],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self) -> None:
                counts["PUT"] += 1
                length = int(self.headers.get("Content-Length") or 0)
                if length > 0:
                    self.rfile.read(length)
                err_body = b'{"error":"busy"}'
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err_body)))
                self.end_headers()
                self.wfile.write(err_body)

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = CorvusClient(
                CorvusConnectionConfig(
                    url=f"http://127.0.0.1:{srv.server_port}",
                    token="corvus_ma_12345678_secret",
                    verify_tls=False,
                    allow_insecure_http=True,
                ),
                max_retries=2,
            )
            who = client.whoami()
            self.assertEqual(who.subject_id, "ma1")
            self.assertEqual(counts["GET"], 2)

            with self.assertRaises(CorvusAPIError):
                client.upsert_secret(
                    path="/servers/web01/root/password",
                    secret_type="account",
                    data={"username": "root", "password": "x"},
                    expires_at=None,
                    labels={},
                    change_note="test",
                )
            self.assertEqual(counts["PUT"], 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_verify_rbac_bindings_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"
fqdn = "web01.example.com"

[[accounts]]
username = "root"
mode = "push"
rotate_password = true
rotate_ssh_key = false
"""
            )
            os.chmod(cfg_path, 0o600)
            cfg = load_config(cfg_path)

            # Least-privilege secret-escrow role scoped to host directory -> zero errors, zero warnings
            escrow_ok = WhoAmIResult(
                subject_type="machine_account",
                subject_id="ma-web01",
                auth_method="machine_account",
                effective_bindings=[
                    {
                        "role_name": "secret-escrow",
                        "scope_path": "/servers/web01.example.com",
                        "rules": [
                            {"resources": ["directories"], "verbs": ["get", "create"]},
                            {"resources": ["secrets"], "verbs": ["get", "create", "update"]},
                        ],
                    }
                ],
            )
            self.assertEqual(verify_rbac_bindings(cfg, escrow_ok), [])
            self.assertEqual(verify_rbac_warnings(cfg, escrow_ok), [])

            # Missing directories:create must fail RBAC preflight
            no_dir_create = WhoAmIResult(
                subject_type="machine_account",
                subject_id="ma-web01",
                auth_method="machine_account",
                effective_bindings=[
                    {
                        "role_name": "custom",
                        "scope_path": "/servers/web01.example.com",
                        "rules": [
                            {"resources": ["secrets"], "verbs": ["get", "create", "update"]},
                        ],
                    }
                ],
            )
            errs = verify_rbac_bindings(cfg, no_dir_create)
            self.assertEqual(len(errs), 1)
            self.assertIn("directories:create", errs[0])

            # Broad scope /servers + excess read_secret_value/delete triggers advisory warnings
            broad_rw = WhoAmIResult(
                subject_type="machine_account",
                subject_id="ma-shared",
                auth_method="machine_account",
                effective_bindings=[
                    {
                        "role_name": "secret-readwrite",
                        "scope_path": "/servers",
                        "rules": [
                            {"resources": ["directories"], "verbs": ["get", "list", "create"]},
                            {"resources": ["secrets"], "verbs": ["get", "list", "create", "update", "delete", "read_secret_value"]},
                        ],
                    }
                ],
            )
            self.assertEqual(verify_rbac_bindings(cfg, broad_rw), [])
            warns = verify_rbac_warnings(cfg, broad_rw)
            self.assertTrue(any("/servers" in w for w in warns))
            self.assertTrue(any("read_secret_value" in w for w in warns))

    def test_init_config_reads_token_from_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "config.toml"
            old_env = os.environ.get("CORVUS_AGENT_TOKEN")
            os.environ["CORVUS_AGENT_TOKEN"] = "corvus_ma_env12345_secret"
            try:
                rc = cli_main(["init-config", "--output", str(out), "--url", "https://corvus.example.com"])
                self.assertEqual(rc, 0)
                text = out.read_text(encoding="utf-8")
                self.assertIn("corvus_ma_env12345_secret", text)
                self.assertIn('mode = "grouped"', text)
            finally:
                if old_env is None:
                    os.environ.pop("CORVUS_AGENT_TOKEN", None)
                else:
                    os.environ["CORVUS_AGENT_TOKEN"] = old_env


if __name__ == "__main__":
    unittest.main()
