from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from corvus_agent.config import ConfigError, load_config, render_example_config, resolve_default_config_path


class TestConfig(unittest.TestCase):
    def test_load_valid_config_and_path_interpolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(render_example_config(url="https://vault.internal", token="corvus_ma_abc12345_secret"))
            os.chmod(cfg_path, 0o600)

            cfg = load_config(cfg_path)
            self.assertEqual(cfg.corvus.url, "https://vault.internal")
            self.assertEqual(cfg.corvus.token, "corvus_ma_abc12345_secret")
            self.assertEqual(cfg.password_policy.mode, "grouped")
            self.assertEqual(cfg.rotation.rotate_before_expiry_hours, 0)
            self.assertEqual(cfg.rotation.max_consecutive_failures, 3)
            self.assertEqual(len(cfg.accounts), 1)
            acc = cfg.accounts[0]
            self.assertEqual(acc.username, "root")
            fqdn = cfg.host_vars["fqdn"]
            self.assertEqual(cfg.resolve_password_path(acc), f"/servers/{fqdn}/root/password")
            self.assertEqual(cfg.resolve_ssh_path(acc), f"/servers/{fqdn}/root/ssh")

    def test_rejects_pull_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"

[[accounts]]
username = "deploy"
mode = "pull"
"""
            )
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("strictly push-only", str(ctx.exception))

    def test_rejects_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"

[[accounts]]
username = "root"
rotate_passwords = true
"""
            )
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("Unknown configuration key", str(ctx.exception))
            self.assertIn("rotate_passwords", str(ctx.exception))

    def test_defaults_to_grouped_even_with_legacy_password_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"

[password_policy]
length = 28
include_symbols = true

[[accounts]]
username = "root"
"""
            )
            os.chmod(cfg_path, 0o600)
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.password_policy.mode, "grouped")
            self.assertEqual(cfg.password_policy.group_count, 5)
            self.assertEqual(cfg.password_policy.group_length, 4)

    def test_rejects_world_readable_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(render_example_config(token="corvus_ma_abc12345_secret"))
            os.chmod(cfg_path, 0o644)

            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("Insecure permissions", str(ctx.exception))

    def test_token_file_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tok_path = Path(tmp) / "token"
            tok_path.write_text("corvus_pat_12345678_secret\n")
            os.chmod(tok_path, 0o600)

            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                f"""
[corvus]
url = "https://corvus.example.com"
token_file = "{tok_path}"

[[accounts]]
username = "root"
mode = "push"
"""
            )
            os.chmod(cfg_path, 0o600)

            cfg = load_config(cfg_path)
            self.assertEqual(cfg.corvus.token, "corvus_pat_12345678_secret")

            os.chmod(tok_path, 0o644)
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_rejects_invalid_token_prefix_and_duplicate_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(render_example_config(token="bad_token"))
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"

[[accounts]]
username = "root"

[[accounts]]
username = "root"
"""
            )
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError):
                load_config(cfg_path)

    def test_fqdn_normalization_override_custom_templates_and_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"
fqdn = "Web01.Prod.Example.COM."
base_path = "/servers/{os}/{fqdn}"
password_secret_template = "{base_path}/{username}-pw"
ssh_secret_template = "{base_path}/{username}-ssh"

[corvus.labels]
env = "prod"

[[accounts]]
username = "root"

[[accounts]]
username = "deploy"
password_secret_path = "/custom/{short_hostname}/deploy/pass"
ssh_secret_path = "/custom/{short_hostname}/deploy/key"
[accounts.labels]
tier = "app"
"""
            )
            os.chmod(cfg_path, 0o600)
            cfg = load_config(cfg_path)
            os_name = cfg.host_vars["os"]
            self.assertEqual(cfg.host_vars["fqdn"], "web01.prod.example.com")
            self.assertEqual(cfg.host_vars["short_hostname"], "web01")
            self.assertEqual(cfg.corvus.labels, {"env": "prod"})
            self.assertEqual(cfg.accounts[1].labels, {"tier": "app"})
            self.assertEqual(cfg.resolve_password_path(cfg.accounts[0]), f"/servers/{os_name}/web01.prod.example.com/root-pw")
            self.assertEqual(cfg.resolve_ssh_path(cfg.accounts[0]), f"/servers/{os_name}/web01.prod.example.com/root-ssh")
            self.assertEqual(cfg.resolve_password_path(cfg.accounts[1]), "/custom/web01/deploy/pass")
            self.assertEqual(cfg.resolve_ssh_path(cfg.accounts[1]), "/custom/web01/deploy/key")

    def test_env_config_path_and_freebsd_default_shell(self) -> None:
        with patch.dict(os.environ, {"CORVUS_AGENT_CONFIG": "/custom/agent.toml"}):
            self.assertEqual(resolve_default_config_path(), Path("/custom/agent.toml"))

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"

[[accounts]]
username = "root"
"""
            )
            os.chmod(cfg_path, 0o600)
            with patch("corvus_agent.config.sys.platform", "freebsd14"):
                cfg = load_config(cfg_path)
                self.assertEqual(cfg.accounts[0].shell, "/bin/sh")

    def test_rejects_invalid_corvus_path_segment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                """
[corvus]
url = "https://corvus.example.com"
token = "corvus_ma_12345678_secret"
base_path = "/servers/invalid$host"

[[accounts]]
username = "root"
"""
            )
            os.chmod(cfg_path, 0o600)
            with self.assertRaises(ConfigError) as ctx:
                load_config(cfg_path)
            self.assertIn("Invalid Corvus path segment", str(ctx.exception))
