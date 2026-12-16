from __future__ import annotations

import datetime
import os
import uuid

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from corvus.audit.logger import redact_sensitive_dict
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.secrets.inspectors import extract_non_sensitive_metadata
from corvus.secrets.schemas import validate_secret_payload


def test_envelope_encrypt_decrypt_roundtrip_and_aad_protection():
    k1 = os.urandom(32)
    k2 = os.urandom(32)
    crypto = EnvelopeCrypto({1: k1}, active_key_version=1)

    node_id = uuid.uuid4()
    other_node_id = uuid.uuid4()
    secret_type_id = uuid.uuid4()
    payload = {"username": "postgres", "password": "s3cr3t-value!"}

    blob = crypto.encrypt_secret(payload, node_id=node_id, secret_type_id=secret_type_id, version=1)
    assert b"s3cr3t-value!" not in blob.encrypted_payload
    assert blob.key_version == 1

    decrypted = crypto.decrypt_secret(
        blob.encrypted_payload,
        blob.wrapped_dek,
        blob.key_version,
        node_id=node_id,
        secret_type_id=secret_type_id,
        version=1,
    )
    assert decrypted == payload

    # Ciphertext transplantation to another node must fail AAD check
    with pytest.raises(InvalidTag):
        crypto.decrypt_secret(
            blob.encrypted_payload,
            blob.wrapped_dek,
            blob.key_version,
            node_id=other_node_id,
            secret_type_id=secret_type_id,
            version=1,
        )

    # Key rotation re-wrap under KEK v2
    rotated_crypto = EnvelopeCrypto({1: k1, 2: k2}, active_key_version=2)
    new_wrapped, new_ver = rotated_crypto.rewrap_dek(blob.wrapped_dek, 1, node_id=node_id)
    assert new_ver == 2

    # Decryptable with v2-only key ring
    v2_only = EnvelopeCrypto({2: k2}, active_key_version=2)
    assert (
        v2_only.decrypt_secret(
            blob.encrypted_payload,
            new_wrapped,
            new_ver,
            node_id=node_id,
            secret_type_id=secret_type_id,
            version=1,
        )
        == payload
    )


def test_aap_custom_secret_schema_validation():
    schema = {
        "inputs": {
            "fields": [
                {"id": "api_key", "label": "API Key", "type": "string", "secret": True},
                {
                    "id": "region",
                    "label": "Region",
                    "type": "string",
                    "choices": ["ap-southeast-2", "us-east-1"],
                    "default": "ap-southeast-2",
                },
                {"id": "port", "label": "Port", "type": "integer", "default": 5432},
                {"id": "tls", "label": "TLS", "type": "boolean", "default": True},
            ],
            "required": ["api_key"],
        }
    }
    cleaned = validate_secret_payload(schema, {"api_key": "tok-123", "port": "5433", "tls": "true"})
    assert cleaned == {"api_key": "tok-123", "region": "ap-southeast-2", "port": 5433, "tls": True}

    with pytest.raises(ValueError, match="required"):
        validate_secret_payload(schema, {"region": "us-east-1"})

    with pytest.raises(ValueError, match="must be one of"):
        validate_secret_payload(schema, {"api_key": "x", "region": "invalid-region"})


def test_certificate_and_ssh_metadata_inspectors():
    # Generate ephemeral self-signed cert
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vault.sigaint.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    cert_meta = extract_non_sensitive_metadata("certificate", {"inputs": {"fields": []}}, {"certificate": cert_pem})
    assert cert_meta["subject_cn"] == "vault.sigaint.local"
    assert cert_meta["expired"] is False
    assert cert_meta["days_remaining"] >= 88

    # Generate ephemeral ed25519 SSH key
    ssh_priv = ed25519.Ed25519PrivateKey.generate()
    ssh_pub = ssh_priv.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")
    ssh_meta = extract_non_sensitive_metadata("ssh-key", {"inputs": {"fields": []}}, {"public_key": ssh_pub, "key_type": "ed25519"})
    assert ssh_meta["algorithm"] == "ed25519"
    assert ssh_meta["fingerprint_sha256"].startswith("SHA256:")


def test_log_redaction():
    dirty = {
        "password": "plain-password",
        "nested": {"private_key": "-----BEGIN PRIVATE KEY-----", "safe": "ok"},
        "note": "leaked corvus_ma_12345678_secretvalue here",
    }
    clean = redact_sensitive_dict(dirty)
    assert clean["password"] == "[REDACTED]"
    assert clean["nested"]["private_key"] == "[REDACTED]"
    assert clean["nested"]["safe"] == "ok"
    assert "secretvalue" not in clean["note"]
