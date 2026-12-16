"""Cryptographic primitives for Corvus Disaster Recovery (chunked AEAD, X25519, Argon2id, atomic 0600 I/O)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BACKUP_MAGIC = b"CORVUSBAK1"
BACKUP_ENC_FORMAT = "corvus-backup-enc/v1"
BPUB_PREFIX = "corvus-bpub-v1:"
BSEC_PREFIX = "corvus-bsec-v1:"
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
MAX_HEADER_BYTES = 64 * 1024  # 64 KiB
NONCE_SIZE = 12
SALT_SIZE = 16
KEY_SIZE = 32

# Argon2id defaults for outer backup archive encryption
BACKUP_ARGON2_TIME_COST = 3
BACKUP_ARGON2_MEMORY_KIB = 65536
BACKUP_ARGON2_PARALLELISM = 1


class BackupCryptoError(ValueError):
    """Raised on backup/recovery-kit cryptographic or key format errors."""


@dataclass(frozen=True)
class BackupKeypair:
    public_key: str
    private_key: str
    fingerprint: str


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    cleaned = text.strip()
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + padding)
    except Exception as exc:
        raise BackupCryptoError("Invalid base64url key encoding") from exc


def compute_key_fingerprint(key_bytes: bytes, *, domain: bytes = b"corvus-kek-fingerprint-v1:") -> str:
    """Compute a non-secret 64-bit truncated SHA-256 fingerprint for key identification."""
    digest = hashlib.sha256(domain + key_bytes).hexdigest()[:16]
    return f"sha256:{digest}"


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_secret_file(path: Path, data: bytes | str, *, mode: int = 0o600) -> None:
    """Atomically write sensitive content to disk with restrictive permissions (default 0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def generate_backup_keypair() -> BackupKeypair:
    """Generate an X25519 keypair for write-only asymmetric backup archive encryption."""
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return BackupKeypair(
        public_key=f"{BPUB_PREFIX}{_b64url_encode(pub_raw)}",
        private_key=f"{BSEC_PREFIX}{_b64url_encode(priv_raw)}",
        fingerprint=compute_key_fingerprint(pub_raw, domain=b"corvus-bpub-fingerprint-v1:"),
    )


def parse_backup_public_key(raw: str) -> tuple[X25519PublicKey, bytes, str]:
    cleaned = (raw or "").strip()
    if not cleaned.startswith(BPUB_PREFIX):
        raise BackupCryptoError(f"Backup public key must start with '{BPUB_PREFIX}'")
    key_bytes = _b64url_decode(cleaned[len(BPUB_PREFIX) :])
    if len(key_bytes) != 32:
        raise BackupCryptoError("Backup public key must decode to exactly 32 bytes")
    pub = X25519PublicKey.from_public_bytes(key_bytes)
    fp = compute_key_fingerprint(key_bytes, domain=b"corvus-bpub-fingerprint-v1:")
    return pub, key_bytes, fp


def parse_backup_private_key(raw: str) -> tuple[X25519PrivateKey, bytes, str]:
    cleaned = (raw or "").strip()
    if not cleaned.startswith(BSEC_PREFIX):
        raise BackupCryptoError(f"Backup private key must start with '{BSEC_PREFIX}'")
    key_bytes = _b64url_decode(cleaned[len(BSEC_PREFIX) :])
    if len(key_bytes) != 32:
        raise BackupCryptoError("Backup private key must decode to exactly 32 bytes")
    priv = X25519PrivateKey.from_private_bytes(key_bytes)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    fp = compute_key_fingerprint(pub_raw, domain=b"corvus-bpub-fingerprint-v1:")
    return priv, pub_raw, fp


def derive_key_argon2id(
    passphrase: str,
    salt: bytes,
    *,
    time_cost: int = BACKUP_ARGON2_TIME_COST,
    memory_cost_kib: int = BACKUP_ARGON2_MEMORY_KIB,
    parallelism: int = BACKUP_ARGON2_PARALLELISM,
) -> bytes:
    if not passphrase:
        raise BackupCryptoError("Passphrase must not be empty")
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost_kib,
        parallelism=parallelism,
        hash_len=KEY_SIZE,
        type=Argon2Type.ID,
    )


def _derive_x25519_shared_key(
    shared_secret: bytes,
    *,
    ephemeral_pub_bytes: bytes,
    recipient_pub_bytes: bytes,
) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=ephemeral_pub_bytes + recipient_pub_bytes,
        info=b"corvus-backup-x25519-v1",
    )
    return hkdf.derive(shared_secret)


def _chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    prefix = base_nonce[:8]
    counter = int.from_bytes(base_nonce[8:], "big") ^ (chunk_index & 0xFFFFFFFF)
    return prefix + counter.to_bytes(4, "big")


def _chunk_aad(header_bytes: bytes, chunk_index: int, is_final: bool) -> bytes:
    return header_bytes + struct.pack(">QB", chunk_index, 1 if is_final else 0)


def is_encrypted_backup_file(path: Path) -> bool:
    with path.open("rb") as fh:
        magic = fh.read(len(BACKUP_MAGIC))
    return magic == BACKUP_MAGIC


def inspect_encrypted_header(path: Path) -> dict[str, Any]:
    """Read and parse the authenticated header of a CORVUSBAK1 encrypted backup file."""
    with path.open("rb") as fh:
        magic = fh.read(len(BACKUP_MAGIC))
        if magic != BACKUP_MAGIC:
            raise BackupCryptoError("File does not have a valid CORVUSBAK1 encrypted backup header")
        len_raw = fh.read(4)
        if len(len_raw) != 4:
            raise BackupCryptoError("Truncated encrypted backup header")
        header_len = struct.unpack(">I", len_raw)[0]
        if header_len == 0 or header_len > MAX_HEADER_BYTES:
            raise BackupCryptoError(f"Invalid encrypted backup header length: {header_len}")
        header_bytes = fh.read(header_len)
        if len(header_bytes) != header_len:
            raise BackupCryptoError("Truncated encrypted backup header body")
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise BackupCryptoError("Malformed JSON in encrypted backup header") from exc
    if not isinstance(header, dict) or header.get("format") != BACKUP_ENC_FORMAT:
        raise BackupCryptoError(f"Unsupported encrypted backup format: {header.get('format') if isinstance(header, dict) else 'unknown'}")
    return header


def encrypt_file_chunked(
    src_path: Path,
    dst_path: Path,
    *,
    passphrase: str | None = None,
    recipient_public_key: str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Encrypt src_path to dst_path using chunked AES-256-GCM (X25519 public key or Argon2id passphrase)."""
    if bool(passphrase) == bool(recipient_public_key):
        raise BackupCryptoError("Specify exactly one of passphrase or recipient_public_key for backup encryption")
    if chunk_size < 1024:
        raise BackupCryptoError("chunk_size must be at least 1024 bytes")

    base_nonce = os.urandom(NONCE_SIZE)
    header: dict[str, Any]
    if recipient_public_key:
        recipient_pub, recipient_pub_bytes, recipient_fp = parse_backup_public_key(recipient_public_key)
        ephemeral_priv = X25519PrivateKey.generate()
        ephemeral_pub_bytes = ephemeral_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        shared = ephemeral_priv.exchange(recipient_pub)
        sym_key = _derive_x25519_shared_key(
            shared,
            ephemeral_pub_bytes=ephemeral_pub_bytes,
            recipient_pub_bytes=recipient_pub_bytes,
        )
        header = {
            "format": BACKUP_ENC_FORMAT,
            "mode": "x25519",
            "cipher": "AES-256-GCM",
            "ephemeral_pub_b64": base64.b64encode(ephemeral_pub_bytes).decode("ascii"),
            "recipient_fingerprint": recipient_fp,
            "nonce_b64": base64.b64encode(base_nonce).decode("ascii"),
            "chunk_size": chunk_size,
        }
    else:
        assert passphrase is not None
        salt = os.urandom(SALT_SIZE)
        sym_key = derive_key_argon2id(
            passphrase,
            salt,
            time_cost=BACKUP_ARGON2_TIME_COST,
            memory_cost_kib=BACKUP_ARGON2_MEMORY_KIB,
            parallelism=BACKUP_ARGON2_PARALLELISM,
        )
        header = {
            "format": BACKUP_ENC_FORMAT,
            "mode": "passphrase",
            "kdf": "argon2id",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "time_cost": BACKUP_ARGON2_TIME_COST,
            "memory_cost_kib": BACKUP_ARGON2_MEMORY_KIB,
            "parallelism": BACKUP_ARGON2_PARALLELISM,
            "cipher": "AES-256-GCM",
            "nonce_b64": base64.b64encode(base_nonce).decode("ascii"),
            "chunk_size": chunk_size,
        }

    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    aesgcm = AESGCM(sym_key)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst_path.name}.", suffix=".tmp", dir=str(dst_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as out_fh, src_path.open("rb") as in_fh:
            out_fh.write(BACKUP_MAGIC)
            out_fh.write(struct.pack(">I", len(header_bytes)))
            out_fh.write(header_bytes)

            chunk_index = 0
            current = in_fh.read(chunk_size)
            while True:
                nxt = in_fh.read(chunk_size)
                is_final = len(nxt) == 0
                ct = aesgcm.encrypt(
                    _chunk_nonce(base_nonce, chunk_index),
                    current,
                    _chunk_aad(header_bytes, chunk_index, is_final),
                )
                out_fh.write(struct.pack(">I", len(ct)))
                out_fh.write(ct)
                if is_final:
                    break
                current = nxt
                chunk_index += 1
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dst_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return header


def decrypt_file_chunked(
    src_path: Path,
    dst_path: Path,
    *,
    passphrase: str | None = None,
    private_key: str | None = None,
) -> dict[str, Any]:
    """Decrypt a CORVUSBAK1 chunked AES-256-GCM backup file to dst_path, verifying all chunk tags & final flag."""
    with src_path.open("rb") as in_fh:
        magic = in_fh.read(len(BACKUP_MAGIC))
        if magic != BACKUP_MAGIC:
            raise BackupCryptoError("Input is not a valid CORVUSBAK1 encrypted backup")
        len_raw = in_fh.read(4)
        if len(len_raw) != 4:
            raise BackupCryptoError("Truncated encrypted backup header")
        header_len = struct.unpack(">I", len_raw)[0]
        if header_len == 0 or header_len > MAX_HEADER_BYTES:
            raise BackupCryptoError(f"Invalid header length: {header_len}")
        header_bytes = in_fh.read(header_len)
        if len(header_bytes) != header_len:
            raise BackupCryptoError("Truncated encrypted backup header body")

        try:
            header = json.loads(header_bytes.decode("utf-8"))
        except Exception as exc:
            raise BackupCryptoError("Corrupted encrypted backup header JSON") from exc

        if not isinstance(header, dict) or header.get("format") != BACKUP_ENC_FORMAT:
            raise BackupCryptoError("Unsupported encrypted backup format")

        mode = header.get("mode")
        base_nonce = base64.b64decode(header["nonce_b64"])
        if len(base_nonce) != NONCE_SIZE:
            raise BackupCryptoError("Invalid base nonce in encrypted backup header")

        if mode == "x25519":
            if not private_key:
                raise BackupCryptoError(
                    "Backup is encrypted with an X25519 public key "
                    f"(fingerprint {header.get('recipient_fingerprint', 'unknown')}); "
                    "provide --private-key / --private-key-file / CORVUS_BACKUP_PRIVATE_KEY"
                )
            priv, pub_bytes, fp = parse_backup_private_key(private_key)
            expected_fp = header.get("recipient_fingerprint")
            if expected_fp and expected_fp != fp:
                raise BackupCryptoError(
                    f"Backup private key fingerprint mismatch: expected {expected_fp}, got {fp}"
                )
            eph_pub_bytes = base64.b64decode(header["ephemeral_pub_b64"])
            eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
            shared = priv.exchange(eph_pub)
            sym_key = _derive_x25519_shared_key(
                shared,
                ephemeral_pub_bytes=eph_pub_bytes,
                recipient_pub_bytes=pub_bytes,
            )
        elif mode == "passphrase":
            if not passphrase:
                raise BackupCryptoError(
                    "Backup is passphrase-encrypted; provide --passphrase / --passphrase-file / CORVUS_BACKUP_PASSPHRASE"
                )
            salt = base64.b64decode(header["salt_b64"])
            sym_key = derive_key_argon2id(
                passphrase,
                salt,
                time_cost=int(header["time_cost"]),
                memory_cost_kib=int(header["memory_cost_kib"]),
                parallelism=int(header["parallelism"]),
            )
        else:
            raise BackupCryptoError(f"Unsupported backup encryption mode: {mode}")

        aesgcm = AESGCM(sym_key)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{dst_path.name}.", suffix=".tmp", dir=str(dst_path.parent))
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as out_fh:
                chunk_index = 0
                saw_final = False
                while True:
                    ct_len_raw = in_fh.read(4)
                    if len(ct_len_raw) == 0:
                        break
                    if len(ct_len_raw) != 4:
                        raise BackupCryptoError("Truncated ciphertext chunk length")
                    ct_len = struct.unpack(">I", ct_len_raw)[0]
                    ct = in_fh.read(ct_len)
                    if len(ct) != ct_len:
                        raise BackupCryptoError("Truncated ciphertext chunk payload")

                    # Peek ahead 1 byte to know if this is the final chunk
                    pos = in_fh.tell()
                    nxt_peek = in_fh.read(1)
                    in_fh.seek(pos)
                    is_final = len(nxt_peek) == 0

                    try:
                        plaintext = aesgcm.decrypt(
                            _chunk_nonce(base_nonce, chunk_index),
                            ct,
                            _chunk_aad(header_bytes, chunk_index, is_final),
                        )
                    except InvalidTag as exc:
                        raise BackupCryptoError(
                            "Failed to decrypt backup archive (wrong key/passphrase, corrupted data, or truncated stream)"
                        ) from exc
                    out_fh.write(plaintext)
                    chunk_index += 1
                    if is_final:
                        saw_final = True
                        break

                if not saw_final:
                    raise BackupCryptoError("Encrypted backup archive contains no chunks or was truncated")
                out_fh.flush()
                os.fsync(out_fh.fileno())
            os.replace(tmp_path, dst_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    return header
