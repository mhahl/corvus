from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from corvus.audit.logger import get_logger
from corvus.metrics.registry import record_crypto_operation

_log = get_logger("corvus.crypto")

NONCE_SIZE = 12
DEK_SIZE = 32


@dataclass(frozen=True)
class EncryptedBlob:
    encrypted_payload: bytes
    wrapped_dek: bytes
    key_version: int


class EnvelopeCrypto:
    """AES-256-GCM envelope encryption with per-secret DEK wrapped by versioned Master KEKs."""

    def __init__(self, master_keys: dict[int, bytes], active_key_version: int) -> None:
        if not master_keys:
            raise ValueError("master_keys must not be empty")
        if active_key_version not in master_keys:
            raise ValueError(f"active_key_version {active_key_version} not present in master_keys")
        for ver, key in master_keys.items():
            if len(key) != 32:
                raise ValueError(f"Master key v{ver} must be 32 bytes")
        self._keks = {ver: AESGCM(key) for ver, key in master_keys.items()}
        self.active_key_version = active_key_version

    @staticmethod
    def _build_aad(node_id: uuid.UUID, secret_type_id: uuid.UUID, version: int) -> bytes:
        return f"corvus:v1:{node_id}:{secret_type_id}:{version}".encode("utf-8")

    @staticmethod
    def _build_dek_aad(node_id: uuid.UUID, key_version: int) -> bytes:
        return f"corvus:dek:v1:{node_id}:{key_version}".encode("utf-8")

    def encrypt_secret(
        self,
        payload: dict[str, Any],
        *,
        node_id: uuid.UUID,
        secret_type_id: uuid.UUID,
        version: int,
    ) -> EncryptedBlob:
        try:
            dek = os.urandom(DEK_SIZE)
            payload_nonce = os.urandom(NONCE_SIZE)
            dek_nonce = os.urandom(NONCE_SIZE)

            plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            payload_aad = self._build_aad(node_id, secret_type_id, version)
            ciphertext = AESGCM(dek).encrypt(payload_nonce, plaintext, payload_aad)

            kek = self._keks[self.active_key_version]
            dek_aad = self._build_dek_aad(node_id, self.active_key_version)
            wrapped_dek = dek_nonce + kek.encrypt(dek_nonce, dek, dek_aad)
        except Exception:
            record_crypto_operation(operation="encrypt", key_version=self.active_key_version, result="error")
            raise

        record_crypto_operation(operation="encrypt", key_version=self.active_key_version, result="ok")
        return EncryptedBlob(
            encrypted_payload=payload_nonce + ciphertext,
            wrapped_dek=wrapped_dek,
            key_version=self.active_key_version,
        )

    def decrypt_secret(
        self,
        encrypted_payload: bytes,
        wrapped_dek: bytes,
        key_version: int,
        *,
        node_id: uuid.UUID,
        secret_type_id: uuid.UUID,
        version: int,
    ) -> dict[str, Any]:
        if key_version not in self._keks:
            record_crypto_operation(operation="decrypt", key_version="unknown", result="error")
            _log.error(
                "decrypt_unknown_kek_version",
                requested_key_version=key_version,
                loaded_key_versions=sorted(self._keks.keys()),
                node_id=str(node_id),
            )
            raise ValueError(f"Unknown master key version: {key_version}")
        if len(wrapped_dek) <= NONCE_SIZE or len(encrypted_payload) <= NONCE_SIZE:
            record_crypto_operation(operation="decrypt", key_version=key_version, result="error")
            _log.error("decrypt_corrupted_blob", node_id=str(node_id), version=version)
            raise ValueError("Corrupted ciphertext or wrapped DEK")

        try:
            dek_nonce = wrapped_dek[:NONCE_SIZE]
            dek_ct = wrapped_dek[NONCE_SIZE:]
            kek = self._keks[key_version]
            dek = kek.decrypt(dek_nonce, dek_ct, self._build_dek_aad(node_id, key_version))

            payload_nonce = encrypted_payload[:NONCE_SIZE]
            payload_ct = encrypted_payload[NONCE_SIZE:]
            plaintext = AESGCM(dek).decrypt(
                payload_nonce,
                payload_ct,
                self._build_aad(node_id, secret_type_id, version),
            )
            result = json.loads(plaintext.decode("utf-8"))
        except Exception:
            record_crypto_operation(operation="decrypt", key_version=key_version, result="error")
            raise

        record_crypto_operation(operation="decrypt", key_version=key_version, result="ok")
        return result

    def rewrap_dek(
        self,
        wrapped_dek: bytes,
        old_key_version: int,
        *,
        node_id: uuid.UUID,
    ) -> tuple[bytes, int]:
        """Re-wrap an existing DEK under active_key_version without touching the secret ciphertext."""
        if old_key_version not in self._keks:
            record_crypto_operation(operation="rewrap", key_version="unknown", result="error")
            raise ValueError(f"Unknown master key version: {old_key_version}")
        try:
            dek_nonce = wrapped_dek[:NONCE_SIZE]
            dek_ct = wrapped_dek[NONCE_SIZE:]
            dek = self._keks[old_key_version].decrypt(
                dek_nonce, dek_ct, self._build_dek_aad(node_id, old_key_version)
            )

            new_nonce = os.urandom(NONCE_SIZE)
            new_kek = self._keks[self.active_key_version]
            new_wrapped = new_nonce + new_kek.encrypt(
                new_nonce, dek, self._build_dek_aad(node_id, self.active_key_version)
            )
        except Exception:
            record_crypto_operation(operation="rewrap", key_version=self.active_key_version, result="error")
            raise

        record_crypto_operation(operation="rewrap", key_version=self.active_key_version, result="ok")
        return new_wrapped, self.active_key_version
