from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from corvus_agent.config import PasswordPolicyConfig, SSHPolicyConfig
from corvus_agent.crypto import (
    compute_ssh_fingerprint,
    generate_password,
    generate_ssh_keypair,
)
from corvus_agent.os_backend.base import OSBackendError, UserInfo
from corvus_agent.os_backend.ssh_files import (
    MANAGED_BEGIN,
    MANAGED_END,
    apply_user_ssh_files,
    render_authorized_keys,
)


class TestCryptoAndSSHFiles(unittest.TestCase):
    def test_generate_password_grouped_default(self) -> None:
        policy = PasswordPolicyConfig()
        self.assertEqual(policy.mode, "grouped")
        pw = generate_password(policy)
        parts = pw.split("-")
        self.assertEqual(len(parts), 5)
        self.assertTrue(all(len(p) == 4 and p.isalnum() for p in parts))
        raw = "".join(parts)
        self.assertTrue(any(c.isupper() for c in raw))
        self.assertTrue(any(c.islower() for c in raw))
        self.assertTrue(any(c.isdigit() for c in raw))
        for ambig in "0Ool1I|`'\"":
            self.assertNotIn(ambig, raw)

    def test_generate_password_passphrase(self) -> None:
        policy = PasswordPolicyConfig(mode="passphrase", word_count=5, group_separator="-")
        pw = generate_password(policy)
        parts = pw.split("-")
        self.assertEqual(len(parts), 6)
        self.assertTrue(any(p[0].isupper() for p in parts[:-1]))
        self.assertTrue(parts[-1].isdigit() and len(parts[-1]) == 2)

    def test_generate_password_random_policy(self) -> None:
        policy = PasswordPolicyConfig(mode="random", length=32, include_symbols=True, exclude_ambiguous=True)
        pw = generate_password(policy)
        self.assertEqual(len(pw), 32)
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(c in policy.symbols for c in pw))
        for ambig in "0Ool1I|`'\"":
            self.assertNotIn(ambig, pw)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_generate_ssh_keypair_default_ecdsa_p384(self) -> None:
        policy = SSHPolicyConfig()
        self.assertEqual(policy.key_type, "ecdsa")
        self.assertEqual(policy.ecdsa_bits, 384)
        kp = generate_ssh_keypair(policy, comment="corvus-agent:host:root:test")
        self.assertTrue(kp.public_key.startswith("ecdsa-sha2-nistp384 "))
        self.assertEqual(kp.key_type, "ecdsa")
        self.assertIn("OPENSSH PRIVATE KEY", kp.private_key)
        self.assertTrue(kp.fingerprint_sha256.startswith("SHA256:"))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_generate_ssh_keypair_ed25519(self) -> None:
        policy = SSHPolicyConfig(key_type="ed25519")
        kp = generate_ssh_keypair(policy, comment="corvus-agent:host:root:test")
        self.assertTrue(kp.public_key.startswith("ssh-ed25519 "))
        self.assertIn("OPENSSH PRIVATE KEY", kp.private_key)
        self.assertTrue(kp.fingerprint_sha256.startswith("SHA256:"))
        self.assertEqual(compute_ssh_fingerprint(kp.public_key), kp.fingerprint_sha256)

    def test_render_authorized_keys_managed_preserves_unmanaged(self) -> None:
        existing = "ssh-ed25519 AAAA_UNMANAGED admin@workstation\n"
        out1 = render_authorized_keys(existing, "ssh-ed25519 AAAA_KEY1 corvus-1", mode="managed")
        self.assertIn("AAAA_UNMANAGED", out1)
        self.assertIn(MANAGED_BEGIN, out1)
        self.assertIn("AAAA_KEY1", out1)
        self.assertIn(MANAGED_END, out1)

        out2 = render_authorized_keys(out1, "ssh-ed25519 AAAA_KEY2 corvus-2", mode="managed")
        self.assertIn("AAAA_UNMANAGED", out2)
        self.assertNotIn("AAAA_KEY1", out2)
        self.assertIn("AAAA_KEY2", out2)

    def test_render_authorized_keys_exclusive(self) -> None:
        existing = "ssh-ed25519 AAAA_OLD admin@workstation\n"
        out = render_authorized_keys(existing, "ssh-ed25519 AAAA_NEW corvus", mode="exclusive")
        self.assertNotIn("AAAA_OLD", out)
        self.assertIn("AAAA_NEW", out)

    def test_apply_user_ssh_files_rejects_symlinks_and_writes_client_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            user = UserInfo(username="testuser", uid=os.getuid(), gid=os.getgid(), home_dir=str(home), shell="/bin/bash")

            with patch("corvus_agent.os_backend.ssh_files.os.chown"):
                apply_user_ssh_files(
                    user,
                    public_key="ssh-ed25519 AAAA_PUB corvus-agent:test",
                    authorized_keys_mode="managed",
                    install_client_key=True,
                    private_key="PRIVATE_KEY_BODY",
                    key_type="ed25519",
                )

            auth_keys = home / ".ssh" / "authorized_keys"
            priv_key = home / ".ssh" / "id_ed25519"
            pub_key = home / ".ssh" / "id_ed25519.pub"
            self.assertEqual(os.stat(home / ".ssh").st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(auth_keys).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(priv_key).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(pub_key).st_mode & 0o777, 0o644)
            self.assertIn("AAAA_PUB", auth_keys.read_text())

            # Symlink attack check
            auth_keys.unlink()
            auth_keys.symlink_to("/etc/passwd")
            with self.assertRaises(OSBackendError):
                with patch("corvus_agent.os_backend.ssh_files.os.chown"):
                    apply_user_ssh_files(
                        user,
                        public_key="ssh-ed25519 AAAA_PUB corvus-agent:test",
                        authorized_keys_mode="managed",
                    )
