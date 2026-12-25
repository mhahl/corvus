from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from corvus_agent.cli import EXIT_CONFIG_ERROR, main
from corvus_agent.config import AccountConfig
from corvus_agent.os_backend.base import UserInfo, get_os_backend
from corvus_agent.os_backend.freebsd import FreeBSDBackend
from corvus_agent.os_backend.linux import LinuxBackend


class TestOSBackendsAndCLI(unittest.TestCase):
    def test_get_os_backend_selection(self) -> None:
        self.assertIsInstance(get_os_backend("linux"), LinuxBackend)
        self.assertIsInstance(get_os_backend("freebsd14"), FreeBSDBackend)

    def test_linux_set_password_pipes_via_stdin(self) -> None:
        backend = LinuxBackend()
        with patch("corvus_agent.os_backend.linux._find_sbin", return_value="/usr/sbin/chpasswd"):
            with patch("corvus_agent.os_backend.linux.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                backend.set_password("root", "SuperSecret!123")
                mock_run.assert_called_once()
                args, kwargs = mock_run.call_args
                self.assertEqual(args[0], ["/usr/sbin/chpasswd"])
                self.assertEqual(kwargs["input"], "root:SuperSecret!123\n")

    def test_freebsd_set_password_and_ensure_user(self) -> None:
        backend = FreeBSDBackend()
        with patch("corvus_agent.os_backend.freebsd._find_pw", return_value="/usr/sbin/pw"):
            with patch("corvus_agent.os_backend.freebsd.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stderr="")
                backend.set_password("root", "FreeBSDSecret!123")
                args, kwargs = mock_run.call_args
                self.assertEqual(args[0], ["/usr/sbin/pw", "usermod", "root", "-h", "0"])
                self.assertEqual(kwargs["input"], "FreeBSDSecret!123\n")

        acc = AccountConfig(username="breakglass", ensure_present=True, groups=("wheel",), shell="/bin/sh")
        with patch("corvus_agent.os_backend.freebsd._find_pw", return_value="/usr/sbin/pw"):
            with patch.object(backend, "user_exists", return_value=False):
                with patch.object(
                    backend,
                    "get_user_info",
                    return_value=UserInfo("breakglass", 1001, 1001, "/home/breakglass", "/bin/sh"),
                ):
                    with patch("corvus_agent.os_backend.freebsd.subprocess.run") as mock_run:
                        mock_run.return_value = MagicMock(returncode=0, stderr="")
                        info = backend.ensure_user(acc)
                        self.assertEqual(info.username, "breakglass")
                        args, _kwargs = mock_run.call_args
                        self.assertEqual(
                            args[0],
                            ["/usr/sbin/pw", "useradd", "breakglass", "-s", "/bin/sh", "-m", "-G", "wheel"],
                        )

    def test_cli_init_config_check_json_and_status_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_file = Path(tmp) / "ma.tok"
            tok_file.write_text("corvus_ma_12345678_secret\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)

            cfg_path = Path(tmp) / "config.toml"
            rc = main(
                [
                    "init-config",
                    "--output",
                    str(cfg_path),
                    "--url",
                    "https://corvus.example.com",
                    "--token-file",
                    str(tok_file),
                    "--fqdn",
                    "web01.example.com",
                    "--password-mode",
                    "grouped",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(os.stat(cfg_path).st_mode & 0o777, 0o600)
            cfg_text = cfg_path.read_text(encoding="utf-8")
            self.assertIn('token = "corvus_ma_12345678_secret"', cfg_text)
            self.assertIn('fqdn = "web01.example.com"', cfg_text)

            # Global --config flag + --json on check-config --offline
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc2 = main(["--config", str(cfg_path), "check-config", "--offline", "--json"])
            self.assertEqual(rc2, 0)
            report = json.loads(buf.getvalue())
            self.assertTrue(report["ok"])
            self.assertEqual(report["password_policy_mode"], "grouped")
            self.assertEqual(report["accounts"][0]["password_path"], "/servers/web01.example.com/root/password")

            # Offline status prints clean '-' instead of vNone/None
            status_buf = io.StringIO()
            with patch("sys.stdout", status_buf):
                rc3 = main(["status", "--config", str(cfg_path), "--offline"])
            self.assertEqual(rc3, 0)
            out = status_buf.getvalue()
            self.assertIn("local=-", out)
            self.assertNotIn("vNone", out)

            # Missing config returns distinct EXIT_CONFIG_ERROR (2)
            rc4 = main(["check-config", "--config", str(Path(tmp) / "missing.toml"), "--offline"])
            self.assertEqual(rc4, EXIT_CONFIG_ERROR)
