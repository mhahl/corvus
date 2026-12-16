"""Offline unified Break-Glass Recovery Kit (passphrase AEAD + pure-Python GF(256) M-of-N Shamir's Secret Sharing)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from corvus.maintain.crypto_utils import (
    BackupCryptoError,
    NONCE_SIZE,
    SALT_SIZE,
    compute_key_fingerprint,
    derive_key_argon2id,
    parse_backup_private_key,
    write_secret_file,
)

RECOVERY_KIT_FORMAT = "corvus-kek-kit/v1"
SHAMIR_SHARE_PREFIX = "corvus-sss-v1"
SHAMIR_INNER_MAGIC = b"CVK1"

# Stronger Argon2id cost for offline recovery kits (128 MiB, time_cost=4).
KIT_ARGON2_TIME_COST = 4
KIT_ARGON2_MEMORY_KIB = 131072
KIT_ARGON2_PARALLELISM = 1


class RecoveryKitError(ValueError):
    """Raised when exporting or reconstructing a Corvus recovery kit or Shamir shares fails."""


@dataclass(frozen=True)
class RecoveryPayload:
    master_keys: dict[int, bytes] = field(default_factory=dict)
    active_key_version: int | None = None
    backup_private_key: str | None = None
    label: str = ""
    exported_at: str = ""

    def key_fingerprints(self) -> dict[str, str]:
        fps: dict[str, str] = {}
        for ver, key_bytes in sorted(self.master_keys.items()):
            fps[f"kek_v{ver}"] = compute_key_fingerprint(key_bytes)
        if self.backup_private_key:
            _, _, bfp = parse_backup_private_key(self.backup_private_key)
            fps["backup_key"] = bfp
        return fps

    def to_canonical_dict(self) -> dict[str, Any]:
        if not self.master_keys and not self.backup_private_key:
            raise RecoveryKitError("Recovery payload must contain Master KEKs, a backup private key, or both")
        data: dict[str, Any] = {
            "label": self.label,
            "exported_at": self.exported_at or datetime.now(timezone.utc).isoformat(),
        }
        if self.master_keys:
            eff_active = (
                self.active_key_version
                if self.active_key_version in self.master_keys
                else max(self.master_keys)
            )
            data["active_key_version"] = eff_active
            data["master_keys"] = {
                str(ver): base64.b64encode(key_bytes).decode("ascii")
                for ver, key_bytes in sorted(self.master_keys.items())
            }
        if self.backup_private_key:
            # Validate format before exporting
            parse_backup_private_key(self.backup_private_key)
            data["backup_private_key"] = self.backup_private_key.strip()
        return data

    @classmethod
    def from_canonical_dict(cls, data: dict[str, Any]) -> "RecoveryPayload":
        if not isinstance(data, dict):
            raise RecoveryKitError("Invalid recovery payload structure")
        master_keys: dict[int, bytes] = {}
        raw_keys = data.get("master_keys") or {}
        if not isinstance(raw_keys, dict):
            raise RecoveryKitError("Invalid master_keys field in recovery payload")
        for ver_str, b64_val in raw_keys.items():
            ver = int(ver_str)
            raw = base64.b64decode(b64_val)
            if len(raw) != 32:
                raise RecoveryKitError(f"Recovered Master KEK v{ver} has invalid length {len(raw)} (expected 32)")
            master_keys[ver] = raw
        active_ver_raw = data.get("active_key_version")
        active_ver = int(active_ver_raw) if active_ver_raw is not None else (max(master_keys) if master_keys else None)
        if master_keys and active_ver not in master_keys:
            raise RecoveryKitError(f"active_key_version {active_ver} not in recovered master_keys")

        bpriv = data.get("backup_private_key")
        if bpriv is not None:
            bpriv = str(bpriv).strip()
            if bpriv:
                parse_backup_private_key(bpriv)
            else:
                bpriv = None

        if not master_keys and not bpriv:
            raise RecoveryKitError("Recovered payload contains neither Master KEKs nor backup private key")

        return cls(
            master_keys=master_keys,
            active_key_version=active_ver,
            backup_private_key=bpriv,
            label=str(data.get("label") or ""),
            exported_at=str(data.get("exported_at") or ""),
        )

    def format_output(self, output_format: str = "env") -> str:
        """Render recovered key material as shell exports, Kubernetes Secret YAML, or JSON."""
        fmt = output_format.strip().lower()
        if fmt == "json":
            return json.dumps(self.to_canonical_dict(), indent=2, sort_keys=True) + "\n"

        if fmt == "env":
            lines: list[str] = []
            if self.master_keys:
                keys_json = json.dumps(
                    {str(v): base64.b64encode(k).decode("ascii") for v, k in sorted(self.master_keys.items())},
                    separators=(",", ":"),
                )
                lines.append(f"export CORVUS_MASTER_KEYS_JSON='{keys_json}'")
                lines.append(f"export CORVUS_ACTIVE_KEY_VERSION='{self.active_key_version}'")
                if len(self.master_keys) == 1 and 1 in self.master_keys:
                    lines.append(
                        f"export CORVUS_MASTER_KEY='{base64.b64encode(self.master_keys[1]).decode('ascii')}'"
                    )
            if self.backup_private_key:
                lines.append(f"export CORVUS_BACKUP_PRIVATE_KEY='{self.backup_private_key}'")
            return "\n".join(lines) + "\n"

        if fmt == "k8s-secret":
            docs: list[str] = []
            if self.master_keys:
                keys_json = json.dumps(
                    {str(v): base64.b64encode(k).decode("ascii") for v, k in sorted(self.master_keys.items())},
                    separators=(",", ":"),
                )
                docs.append(
                    "apiVersion: v1\n"
                    "kind: Secret\n"
                    "metadata:\n"
                    "  name: corvus-app-secrets\n"
                    "  namespace: corvus\n"
                    "type: Opaque\n"
                    "stringData:\n"
                    f"  CORVUS_MASTER_KEYS_JSON: '{keys_json}'\n"
                    f"  CORVUS_ACTIVE_KEY_VERSION: \"{self.active_key_version}\"\n"
                )
            if self.backup_private_key:
                docs.append(
                    "apiVersion: v1\n"
                    "kind: Secret\n"
                    "metadata:\n"
                    "  name: corvus-restore-key\n"
                    "  namespace: corvus\n"
                    "type: Opaque\n"
                    "stringData:\n"
                    f"  CORVUS_BACKUP_PRIVATE_KEY: \"{self.backup_private_key}\"\n"
                )
            return "---\n".join(docs)

        raise RecoveryKitError(f"Unsupported output format: {output_format}")


# ---------------------------------------------------------------------------
# 1. Passphrase-Encrypted Offline Recovery Kit (Argon2id + AES-256-GCM)
# ---------------------------------------------------------------------------


def export_passphrase_kit(
    payload: RecoveryPayload,
    passphrase: str,
    *,
    time_cost: int = KIT_ARGON2_TIME_COST,
    memory_cost_kib: int = KIT_ARGON2_MEMORY_KIB,
    parallelism: int = KIT_ARGON2_PARALLELISM,
) -> dict[str, Any]:
    """Encrypt a RecoveryPayload with Argon2id + AES-256-GCM into a JSON recovery kit document."""
    if not passphrase:
        raise RecoveryKitError("Passphrase must not be empty")
    canonical = payload.to_canonical_dict()
    plaintext = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key_argon2id(
        passphrase,
        salt,
        time_cost=time_cost,
        memory_cost_kib=memory_cost_kib,
        parallelism=parallelism,
    )

    header = {
        "format": RECOVERY_KIT_FORMAT,
        "created_at": canonical["exported_at"],
        "label": payload.label,
        "contains_master_keys": bool(payload.master_keys),
        "contains_backup_private_key": bool(payload.backup_private_key),
        "key_versions": sorted(payload.master_keys.keys()),
        "active_key_version": payload.active_key_version if payload.master_keys else None,
        "key_fingerprints": payload.key_fingerprints(),
        "kdf": {
            "algorithm": "argon2id",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "time_cost": time_cost,
            "memory_cost_kib": memory_cost_kib,
            "parallelism": parallelism,
        },
        "cipher": {
            "algorithm": "AES-256-GCM",
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        },
    }
    aad = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    return {
        "header": header,
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }


def recover_passphrase_kit(kit_doc: dict[str, Any], passphrase: str) -> RecoveryPayload:
    """Decrypt and authenticate a passphrase-encrypted JSON recovery kit document."""
    if not isinstance(kit_doc, dict) or "header" not in kit_doc or "ciphertext_b64" not in kit_doc:
        raise RecoveryKitError("Malformed recovery kit file")
    header = kit_doc["header"]
    if not isinstance(header, dict) or header.get("format") != RECOVERY_KIT_FORMAT:
        raise RecoveryKitError(f"Unsupported recovery kit format: {header.get('format') if isinstance(header, dict) else 'unknown'}")

    kdf = header.get("kdf") or {}
    cipher = header.get("cipher") or {}
    try:
        salt = base64.b64decode(kdf["salt_b64"])
        nonce = base64.b64decode(cipher["nonce_b64"])
        ciphertext = base64.b64decode(kit_doc["ciphertext_b64"])
        key = derive_key_argon2id(
            passphrase,
            salt,
            time_cost=int(kdf["time_cost"]),
            memory_cost_kib=int(kdf["memory_cost_kib"]),
            parallelism=int(kdf["parallelism"]),
        )
    except (KeyError, ValueError, BackupCryptoError) as exc:
        raise RecoveryKitError(f"Invalid recovery kit parameters: {exc}") from exc

    aad = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise RecoveryKitError("Failed to decrypt recovery kit (incorrect passphrase or tampered kit file)") from exc

    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise RecoveryKitError("Decrypted recovery kit payload is corrupted") from exc
    return RecoveryPayload.from_canonical_dict(parsed)


# ---------------------------------------------------------------------------
# 2. Pure-Python M-of-N Shamir's Secret Sharing over GF(256) (AES poly 0x11B)
# ---------------------------------------------------------------------------


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) with AES irreducible polynomial x^8+x^4+x^3+x+1 (0x11B)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a: int, exp: int) -> int:
    result = 1
    base = a
    e = exp
    while e > 0:
        if e & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        e >>= 1
    return result


# Precomputed GF(256) multiplicative inverse table: inv(a) = a^254 for a in 1..255.
_GF_INV_TABLE: tuple[int, ...] = tuple(0 if i == 0 else _gf_pow(i, 254) for i in range(256))


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Division by zero in GF(256)")
    return _GF_INV_TABLE[a]


def _gf_eval_poly(coeffs: bytes, x: int) -> int:
    """Evaluate polynomial c_0 + c_1*x + ... + c_{m-1}*x^{m-1} using Horner's method."""
    acc = 0
    for c in reversed(coeffs):
        acc = _gf_mul(acc, x) ^ c
    return acc


def split_bytes_shamir(secret: bytes, *, threshold: int, shares: int) -> list[tuple[int, bytes]]:
    """Split raw bytes into N shares requiring any M shares to reconstruct over GF(256)."""
    if not secret:
        raise RecoveryKitError("Secret bytes must not be empty")
    if threshold < 1 or shares < 1:
        raise RecoveryKitError("threshold and shares must be >= 1")
    if threshold > shares:
        raise RecoveryKitError(f"threshold ({threshold}) cannot exceed total shares ({shares})")
    if shares > 255:
        raise RecoveryKitError("Total shares cannot exceed 255 in GF(256)")

    out = [bytearray(len(secret)) for _ in range(shares)]
    rand_degree = threshold - 1

    for byte_idx, secret_byte in enumerate(secret):
        if rand_degree > 0:
            coeffs = bytes([secret_byte]) + os.urandom(rand_degree)
        else:
            coeffs = bytes([secret_byte])
        for share_idx in range(1, shares + 1):
            out[share_idx - 1][byte_idx] = _gf_eval_poly(coeffs, share_idx)

    return [(i + 1, bytes(buf)) for i, buf in enumerate(out)]


def combine_bytes_shamir(shares: list[tuple[int, bytes]]) -> bytes:
    """Reconstruct raw bytes from M distinct (x, y_bytes) shares using Lagrange interpolation at x=0."""
    if not shares:
        raise RecoveryKitError("At least one share is required")
    xs = [x for x, _ in shares]
    if any(x < 1 or x > 255 for x in xs):
        raise RecoveryKitError("Share indices must be between 1 and 255")
    if len(set(xs)) != len(xs):
        raise RecoveryKitError("Duplicate share index provided")

    length = len(shares[0][1])
    if length == 0 or any(len(y) != length for _, y in shares):
        raise RecoveryKitError("All shares must have identical non-zero byte length")

    # Precompute Lagrange basis weights L_j(0) = prod_{m != j} x_m / (x_j ^ x_m)
    k = len(shares)
    weights = [0] * k
    for j in range(k):
        num = 1
        den = 1
        xj = xs[j]
        for m in range(k):
            if m == j:
                continue
            xm = xs[m]
            num = _gf_mul(num, xm)
            den = _gf_mul(den, xj ^ xm)
        weights[j] = _gf_mul(num, _gf_inv(den))

    result = bytearray(length)
    ys = [y for _, y in shares]
    for byte_idx in range(length):
        val = 0
        for j in range(k):
            val ^= _gf_mul(ys[j][byte_idx], weights[j])
        result[byte_idx] = val
    return bytes(result)


@dataclass(frozen=True)
class ShamirShareBundle:
    kit_id: str
    threshold: int
    total_shares: int
    label: str
    created_at: str
    key_fingerprints: dict[str, str]
    shares: list[str]

    def render_custody_card(self, share_number: int) -> str:
        """Render a printable offline custody card for share_number (1-indexed)."""
        if share_number < 1 or share_number > len(self.shares):
            raise RecoveryKitError(f"Invalid share number: {share_number}")
        token = self.shares[share_number - 1]
        fps = "\n".join(f"  - {k}: {v}" for k, v in sorted(self.key_fingerprints.items()))
        return (
            "======================================================================\n"
            "              CORVUS BREAK-GLASS RECOVERY SHARE CARD\n"
            "======================================================================\n"
            f"Share:        {share_number} of {self.total_shares} (Threshold: any {self.threshold} shares required)\n"
            f"Kit ID:       {self.kit_id}\n"
            f"Label:        {self.label or '(unlabeled)'}\n"
            f"Created UTC:  {self.created_at}\n"
            "Key Fingerprints:\n"
            f"{fps}\n"
            "----------------------------------------------------------------------\n"
            "SHARE TOKEN (KEEP CONFIDENTIAL — STORE SEPARATELY FROM BACKUPS):\n\n"
            f"{token}\n\n"
            "----------------------------------------------------------------------\n"
            "RECOVERY COMMAND (AIR-GAPPED / ZERO DB ACCESS REQUIRED):\n"
            f"  corvus-maintain recover-keys --share '<SHARE_1>' ... ({self.threshold} shares)\n"
            "======================================================================\n"
        )


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(raw: str) -> bytes:
    cleaned = raw.strip()
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + pad)
    except Exception as exc:
        raise RecoveryKitError("Malformed base64url share data") from exc


def split_keys_shamir(
    payload: RecoveryPayload,
    *,
    threshold: int = 3,
    shares: int = 5,
) -> ShamirShareBundle:
    """Split a unified RecoveryPayload into M-of-N checksummed Shamir share tokens."""
    canonical = payload.to_canonical_dict()
    canonical_bytes = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    # Inner integrity commitment inside the split bytes: strictly zero leakage to < M shares.
    framed = SHAMIR_INNER_MAGIC + hashlib.sha256(canonical_bytes).digest() + canonical_bytes
    kit_id = secrets.token_hex(6)

    raw_shares = split_bytes_shamir(framed, threshold=threshold, shares=shares)
    tokens = [
        f"{SHAMIR_SHARE_PREFIX}:{threshold}-of-{shares}:{idx}:{kit_id}:{_b64url_encode(data)}"
        for idx, data in raw_shares
    ]
    return ShamirShareBundle(
        kit_id=kit_id,
        threshold=threshold,
        total_shares=shares,
        label=payload.label,
        created_at=canonical["exported_at"],
        key_fingerprints=payload.key_fingerprints(),
        shares=tokens,
    )


def extract_share_tokens_from_text(text_content: str) -> list[str]:
    """Extract corvus-sss-v1 share tokens from raw token lines or printed custody cards."""
    tokens: list[str] = []
    for line in text_content.splitlines():
        cleaned = line.strip()
        if cleaned.startswith(f"{SHAMIR_SHARE_PREFIX}:"):
            tokens.append(cleaned)
    return tokens


def combine_keys_shamir(share_tokens: list[str]) -> RecoveryPayload:
    """Reconstruct and cryptographically verify a RecoveryPayload from >= M Shamir share tokens."""
    cleaned_tokens = [t.strip() for t in share_tokens if t and t.strip()]
    if not cleaned_tokens:
        raise RecoveryKitError("No Shamir share tokens provided")

    parsed: list[tuple[int, int, int, str, bytes]] = []
    for tok in cleaned_tokens:
        parts = tok.split(":")
        if len(parts) != 5 or parts[0] != SHAMIR_SHARE_PREFIX:
            raise RecoveryKitError("Malformed Shamir share token format (expected corvus-sss-v1:M-of-N:idx:kit_id:data)")
        mn = parts[1].split("-of-")
        if len(mn) != 2:
            raise RecoveryKitError(f"Malformed threshold specification in share: {parts[1]}")
        try:
            m = int(mn[0])
            n = int(mn[1])
            idx = int(parts[2])
        except ValueError as exc:
            raise RecoveryKitError("Invalid integer metadata in Shamir share token") from exc
        kit_id = parts[3]
        raw_data = _b64url_decode(parts[4])
        parsed.append((m, n, idx, kit_id, raw_data))

    ref_m, ref_n, _, ref_kit_id, _ = parsed[0]
    seen_indices: set[int] = set()
    share_pairs: list[tuple[int, bytes]] = []
    for m, n, idx, kit_id, raw_data in parsed:
        if (m, n, kit_id) != (ref_m, ref_n, ref_kit_id):
            raise RecoveryKitError(
                f"Share metadata mismatch: expected {ref_m}-of-{ref_n} kit '{ref_kit_id}', "
                f"got {m}-of-{n} kit '{kit_id}'"
            )
        if idx in seen_indices:
            raise RecoveryKitError(f"Duplicate Shamir share index #{idx} supplied")
        seen_indices.add(idx)
        share_pairs.append((idx, raw_data))

    if len(share_pairs) < ref_m:
        raise RecoveryKitError(
            f"Insufficient Shamir shares: received {len(share_pairs)}, but threshold requires at least {ref_m}"
        )

    # Interpolate using the first M shares (and verify any additional shares match via inner digest check).
    reconstructed = combine_bytes_shamir(share_pairs[:ref_m])
    if len(reconstructed) < len(SHAMIR_INNER_MAGIC) + 32 or not reconstructed.startswith(SHAMIR_INNER_MAGIC):
        raise RecoveryKitError("Failed to reconstruct valid key payload (corrupted share or wrong share combination)")

    expected_digest = reconstructed[len(SHAMIR_INNER_MAGIC) : len(SHAMIR_INNER_MAGIC) + 32]
    json_bytes = reconstructed[len(SHAMIR_INNER_MAGIC) + 32 :]
    actual_digest = hashlib.sha256(json_bytes).digest()
    if actual_digest != expected_digest:
        raise RecoveryKitError("Reconstructed payload failed SHA-256 integrity verification (one or more shares are corrupted)")

    # If extra shares (> M) were supplied, verify every extra share also produces the exact same payload.
    for extra_idx in range(ref_m, len(share_pairs)):
        probe_set = share_pairs[: ref_m - 1] + [share_pairs[extra_idx]]
        if combine_bytes_shamir(probe_set) != reconstructed:
            raise RecoveryKitError(
                f"Inconsistent extra Shamir share #{share_pairs[extra_idx][0]} detected during verification"
            )

    try:
        parsed_json = json.loads(json_bytes.decode("utf-8"))
    except Exception as exc:
        raise RecoveryKitError("Reconstructed Shamir payload is not valid JSON") from exc

    return RecoveryPayload.from_canonical_dict(parsed_json)


def write_shamir_cards(bundle: ShamirShareBundle, output_dir: Path) -> list[Path]:
    """Write individual 0600 custody card files share-1-of-N.txt .. share-N-of-N.txt into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for i in range(1, bundle.total_shares + 1):
        card_path = output_dir / f"corvus-share-{i}-of-{bundle.total_shares}-{bundle.kit_id}.txt"
        write_secret_file(card_path, bundle.render_custody_card(i), mode=0o600)
        written.append(card_path)
    return written
