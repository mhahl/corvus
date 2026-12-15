"""Cryptographic password and SSH keypair generation utilities."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from pathlib import Path
import secrets
import shutil
import string
import subprocess
import tempfile

from corvus_agent.config import PasswordPolicyConfig, SSHPolicyConfig

_AMBIGUOUS_CHARS = frozenset("0Ool1I|`'\"")


class CryptoGenerationError(RuntimeError):
    """Raised when local credential generation fails."""


@dataclass(frozen=True)
class SSHKeyPair:
    key_type: str
    public_key: str
    private_key: str
    fingerprint_sha256: str


def generate_password(policy: PasswordPolicyConfig) -> str:
    """Generate a CSPRNG password satisfying character-class requirements."""
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = policy.symbols if policy.include_symbols else ""

    if policy.exclude_ambiguous:
        upper = "".join(c for c in upper if c not in _AMBIGUOUS_CHARS)
        lower = "".join(c for c in lower if c not in _AMBIGUOUS_CHARS)
        digits = "".join(c for c in digits if c not in _AMBIGUOUS_CHARS)
        symbols = "".join(c for c in symbols if c not in _AMBIGUOUS_CHARS)

    pools = [upper, lower, digits]
    if symbols:
        pools.append(symbols)

    full_alphabet = "".join(pools)
    if not full_alphabet or any(not p for p in pools):
        raise CryptoGenerationError("Password policy leaves an empty character pool")
    if policy.length < len(pools):
        raise CryptoGenerationError(f"Password length {policy.length} is shorter than required character classes")

    rng = secrets.SystemRandom()
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(full_alphabet) for _ in range(policy.length - len(pools)))
    rng.shuffle(chars)
    return "".join(chars)


def compute_ssh_fingerprint(public_key: str) -> str:
    parts = public_key.strip().split()
    if len(parts) < 2:
        return ""
    try:
        raw = base64.b64decode(parts[1])
        digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        return f"SHA256:{digest}"
    except Exception:
        return ""


def _resolve_ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    if not Path(exe).is_file():
        raise CryptoGenerationError("ssh-keygen binary not found on system")
    return exe


def generate_ssh_keypair(policy: SSHPolicyConfig, *, comment: str) -> SSHKeyPair:
    """Generate an OpenSSH keypair in an ephemeral 0700 directory via ssh-keygen."""
    ssh_keygen = _resolve_ssh_keygen()
    with tempfile.TemporaryDirectory(prefix="corvus-keygen-") as tmpdir:
        tmp_path = Path(tmpdir)
        tmp_path.chmod(0o700)
        key_file = tmp_path / "id_key"

        cmd = [ssh_keygen, "-q", "-t", policy.key_type, "-N", "", "-C", comment, "-f", str(key_file)]
        if policy.key_type == "rsa":
            cmd.extend(["-b", str(policy.rsa_bits)])
        elif policy.key_type == "ecdsa":
            cmd.extend(["-b", str(policy.ecdsa_bits)])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise CryptoGenerationError(f"ssh-keygen failed: {proc.stderr.strip() or proc.stdout.strip()}")

        private_key = key_file.read_text(encoding="utf-8")
        public_key = Path(f"{key_file}.pub").read_text(encoding="utf-8").strip()
        return SSHKeyPair(
            key_type=policy.key_type,
            public_key=public_key,
            private_key=private_key,
            fingerprint_sha256=compute_ssh_fingerprint(public_key),
        )


def derive_public_key_from_private(private_key: str) -> str:
    """Derive an OpenSSH public key line from a PEM/OpenSSH private key."""
    ssh_keygen = _resolve_ssh_keygen()
    with tempfile.TemporaryDirectory(prefix="corvus-pub-") as tmpdir:
        tmp_path = Path(tmpdir)
        tmp_path.chmod(0o700)
        key_file = tmp_path / "id_key"
        key_file.write_text(private_key, encoding="utf-8")
        key_file.chmod(0o600)
        proc = subprocess.run([ssh_keygen, "-y", "-f", str(key_file)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise CryptoGenerationError(f"Failed to derive public key: {proc.stderr.strip()}")
        return proc.stdout.strip()
