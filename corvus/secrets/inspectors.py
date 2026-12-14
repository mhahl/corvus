from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def _inspect_certificate(payload: dict[str, Any]) -> dict[str, Any]:
    cert_pem = (payload.get("certificate") or "").strip()
    if not cert_pem:
        return {}
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        cn_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        subject_cn = cn_attrs[0].value if cn_attrs else cert.subject.rfc4514_string()
        issuer_attrs = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        issuer_cn = issuer_attrs[0].value if issuer_attrs else cert.issuer.rfc4514_string()
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(timezone.utc)
        days_remaining = (not_after - now).days

        sans: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            sans = list(san_ext.value.get_values_for_type(x509.DNSName))[:10]
        except x509.ExtensionNotFound:
            pass

        return {
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_remaining": days_remaining,
            "expired": not_after < now,
            "sans": sans,
            "serial_hex": format(cert.serial_number, "x"),
        }
    except Exception:
        return {"parse_warning": "Unable to parse X.509 certificate PEM metadata"}


def _inspect_ssh_key(payload: dict[str, Any]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    pub_key_str = (payload.get("public_key") or "").strip()
    key_type = (payload.get("key_type") or "").strip()
    if key_type:
        meta["key_type"] = key_type

    if pub_key_str:
        try:
            pub_key = serialization.load_ssh_public_key(pub_key_str.encode("utf-8"))
            key_cls = type(pub_key).__name__.lower()
            if "ed25519" in key_cls:
                meta["algorithm"] = "ed25519"
            elif "rsa" in key_cls:
                meta["algorithm"] = f"rsa-{pub_key.key_size}"
            elif "ecdsa" in key_cls:
                meta["algorithm"] = f"ecdsa-{pub_key.key_size}"
            else:
                meta["algorithm"] = key_cls

            parts = pub_key_str.split()
            if len(parts) >= 2:
                raw = base64.b64decode(parts[1])
                digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
                meta["fingerprint_sha256"] = f"SHA256:{digest}"
        except Exception:
            meta["parse_warning"] = "Unable to parse SSH public key metadata"
    return meta


def extract_non_sensitive_metadata(
    secret_type_name: str,
    schema_spec: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Extract safe, non-sensitive summary metadata for UI badges and listings."""
    meta: dict[str, Any] = {}
    inputs = schema_spec.get("inputs", {})
    static_ids: set[str] = set()
    for field in inputs.get("fields", []):
        fid = field["id"]
        static_ids.add(fid)
        if not field.get("secret", False) and fid in payload:
            val = payload[fid]
            if isinstance(val, str) and len(val) <= 128 and "\n" not in val and val != "":
                meta[f"field_{fid}"] = val

    if inputs.get("allow_extra_fields"):
        meta["kv_keys"] = sorted(k for k in payload.keys() if k not in static_ids)

    if secret_type_name == "certificate":
        meta.update(_inspect_certificate(payload))
    elif secret_type_name == "ssh-key":
        meta.update(_inspect_ssh_key(payload))

    return meta
