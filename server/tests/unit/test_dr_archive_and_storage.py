"""Unit tests for chunked AEAD encryption (X25519 + Argon2id), archive tamper checks, S3/local storage, and Prometheus metrics."""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import struct
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from corvus.maintain.archive import BACKUP_FORMAT_VERSION, BackupArchiveError, open_and_verify_archive_bundle
from corvus.maintain.crypto_utils import (
    BACKUP_MAGIC,
    BackupCryptoError,
    decrypt_file_chunked,
    encrypt_file_chunked,
    generate_backup_keypair,
)
from corvus.maintain.metrics import MetricSample, write_prometheus_metrics
from corvus.maintain.storage import (
    StorageConfig,
    download_backup,
    list_backups,
    prune_backups,
    resolve_output_uri,
    upload_backup,
)


def test_chunked_aead_x25519_and_passphrase_roundtrip_and_attacks(tmp_path: Path) -> None:
    # Multi-chunk payload (> 3 chunks at 2048 bytes each)
    plaintext = os.urandom(2048 * 3 + 517)
    src = tmp_path / "payload.bin"
    src.write_bytes(plaintext)

    # 1. X25519 asymmetric write-only encryption
    kp = generate_backup_keypair()
    other_kp = generate_backup_keypair()
    enc_x25519 = tmp_path / "out.x25519.enc"
    dec_x25519 = tmp_path / "dec.x25519.bin"

    hdr = encrypt_file_chunked(src, enc_x25519, recipient_public_key=kp.public_key, chunk_size=2048)
    assert hdr["mode"] == "x25519"
    assert stat.S_IMODE(enc_x25519.stat().st_mode) == 0o600

    decrypt_file_chunked(enc_x25519, dec_x25519, private_key=kp.private_key)
    assert dec_x25519.read_bytes() == plaintext

    # Wrong private key rejected immediately via fingerprint mismatch
    with pytest.raises(BackupCryptoError, match="fingerprint mismatch"):
        decrypt_file_chunked(enc_x25519, tmp_path / "wrong.bin", private_key=other_kp.private_key)

    # 2. Argon2id passphrase encryption
    enc_pass = tmp_path / "out.pass.enc"
    dec_pass = tmp_path / "dec.pass.bin"
    hdr_p = encrypt_file_chunked(src, enc_pass, passphrase="super-secret-backup-pass", chunk_size=2048)
    assert hdr_p["mode"] == "passphrase"
    decrypt_file_chunked(enc_pass, dec_pass, passphrase="super-secret-backup-pass")
    assert dec_pass.read_bytes() == plaintext

    with pytest.raises(BackupCryptoError, match="Failed to decrypt"):
        decrypt_file_chunked(enc_pass, tmp_path / "bad.bin", passphrase="wrong-password")

    # 3. Truncation attack (drop last chunk) must fail due to is_final AAD binding
    raw = enc_x25519.read_bytes()
    header_len = struct.unpack(">I", raw[len(BACKUP_MAGIC) : len(BACKUP_MAGIC) + 4])[0]
    pos = len(BACKUP_MAGIC) + 4 + header_len
    chunks: list[tuple[int, bytes]] = []
    while pos < len(raw):
        clen = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunks.append((clen, raw[pos + 4 : pos + 4 + clen]))
        pos += 4 + clen
    assert len(chunks) == 4

    truncated = tmp_path / "truncated.enc"
    with truncated.open("wb") as fh:
        fh.write(raw[: len(BACKUP_MAGIC) + 4 + header_len])
        for clen, cdata in chunks[:-1]:
            fh.write(struct.pack(">I", clen))
            fh.write(cdata)
    with pytest.raises(BackupCryptoError, match="Failed to decrypt"):
        decrypt_file_chunked(truncated, tmp_path / "trunc_dec.bin", private_key=kp.private_key)

    # 4. Chunk reorder attack (swap chunk 0 and chunk 1) must fail due to chunk_index AAD + nonce binding
    reordered = tmp_path / "reordered.enc"
    swapped = [chunks[1], chunks[0], chunks[2], chunks[3]]
    with reordered.open("wb") as fh:
        fh.write(raw[: len(BACKUP_MAGIC) + 4 + header_len])
        for clen, cdata in swapped:
            fh.write(struct.pack(">I", clen))
            fh.write(cdata)
    with pytest.raises(BackupCryptoError, match="Failed to decrypt"):
        decrypt_file_chunked(reordered, tmp_path / "reord_dec.bin", private_key=kp.private_key)


def test_archive_manifest_tamper_detection(tmp_path: Path) -> None:
    tar_path = tmp_path / "tampered.corvus-backup"
    row_bytes = b'{"key":"app_name","value":"Corvus"}\n'
    good_sha = hashlib.sha256(row_bytes).hexdigest()
    manifest = {
        "format_version": BACKUP_FORMAT_VERSION,
        "created_at": "2026-12-16T00:00:00+00:00",
        "schema_revision": "0013_cli_device_auth",
        "key_versions_present": [],
        "tables": {
            "platform_settings": {"row_count": 1, "sha256": good_sha},
        },
    }

    # Write archive where table bytes don't match manifest sha256
    with tarfile.open(tar_path, "w:gz") as tf:
        m_bytes = json.dumps(manifest).encode("utf-8")
        mi = tarfile.TarInfo("manifest.json")
        mi.size = len(m_bytes)
        tf.addfile(mi, io.BytesIO(m_bytes))

        bad_row = b'{"key":"app_name","value":"TAMPERED"}\n'
        ti = tarfile.TarInfo("tables/platform_settings.jsonl")
        ti.size = len(bad_row)
        tf.addfile(ti, io.BytesIO(bad_row))

    with pytest.raises(BackupArchiveError, match="Integrity check failed"):
        with open_and_verify_archive_bundle(tar_path):
            pass


class _FakeS3Client:
    """In-memory S3 mock supporting upload, download, list_objects_v2 paginator, and Object Lock delete errors."""

    def __init__(self, *, locked_keys: set[str] | None = None) -> None:
        self.objects: dict[tuple[str, str], dict[str, Any]] = {}
        self.locked_keys = locked_keys or set()

    def upload_file(self, filename: str, bucket: str, key: str, ExtraArgs: dict[str, Any] | None = None) -> None:
        self.objects[(bucket, key)] = {
            "Body": Path(filename).read_bytes(),
            "LastModified": datetime.now(timezone.utc),
            "ExtraArgs": ExtraArgs or {},
        }

    def download_file(self, bucket: str, key: str, filename: str) -> None:
        obj = self.objects[(bucket, key)]
        Path(filename).write_bytes(obj["Body"])

    def get_paginator(self, op_name: str) -> Any:
        assert op_name == "list_objects_v2"
        parent = self

        class _Paginator:
            def paginate(self, Bucket: str, Prefix: str = "") -> list[dict[str, Any]]:
                contents = []
                for (b, k), data in parent.objects.items():
                    if b == Bucket and k.startswith(Prefix):
                        contents.append({"Key": k, "Size": len(data["Body"]), "LastModified": data["LastModified"]})
                return [{"Contents": contents}]

        return _Paginator()

    def delete_object(self, Bucket: str, Key: str) -> None:
        if Key in self.locked_keys:
            exc = RuntimeError("An error occurred (AccessDenied) when calling DeleteObject: Object Lock retention active")
            exc.response = {"Error": {"Code": "AccessDenied", "Message": "Object Lock retention active"}}  # type: ignore[attr-defined]
            raise exc
        self.objects.pop((Bucket, Key), None)


def test_s3_storage_upload_download_list_and_worm_prune(tmp_path: Path) -> None:
    fake_s3 = _FakeS3Client(locked_keys={"prod/corvus-backup-20260101T000000Z.corvus-backup.enc"})
    cfg = StorageConfig(endpoint_url="https://minio.local:9000", region="us-east-1", path_style=True, sse="AES256")

    # Upload 3 backups with distinct timestamps
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    sample_file = tmp_path / "snap.corvus-backup.enc"
    sample_file.write_bytes(b"encrypted-backup-payload")

    keys = [
        ("corvus-backup-20260101T000000Z.corvus-backup.enc", now - timedelta(days=120)),  # locked!
        ("corvus-backup-20260201T000000Z.corvus-backup.enc", now - timedelta(days=100)),  # deletable!
        ("corvus-backup-20261216T020000Z.corvus-backup.enc", now - timedelta(hours=10)),  # kept!
    ]
    for name, ts in keys:
        uri = resolve_output_uri("s3://corvus-bucket/prod/", name)
        upload_backup(sample_file, uri, config=cfg, sha256_hex="abc123", s3_client=fake_s3)
        fake_s3.objects[("corvus-bucket", f"prod/{name}")]["LastModified"] = ts

    # Verify ExtraArgs propagated SSE + sha256 metadata
    extra = fake_s3.objects[("corvus-bucket", "prod/corvus-backup-20261216T020000Z.corvus-backup.enc")]["ExtraArgs"]
    assert extra["ServerSideEncryption"] == "AES256"
    assert extra["Metadata"]["corvus-backup-sha256"] == "abc123"

    # List returns newest-first
    listed = list_backups("s3://corvus-bucket/prod/", config=cfg, s3_client=fake_s3)
    assert [i.name for i in listed] == [
        "corvus-backup-20261216T020000Z.corvus-backup.enc",
        "corvus-backup-20260201T000000Z.corvus-backup.enc",
        "corvus-backup-20260101T000000Z.corvus-backup.enc",
    ]

    # Download roundtrip
    dl_file = tmp_path / "downloaded.enc"
    download_backup(listed[0].uri, dl_file, config=cfg, s3_client=fake_s3)
    assert dl_file.read_bytes() == b"encrypted-backup-payload"

    # Prune keep_last=1 + older_than_days=90: deletes unlocked old backup, warns on WORM-locked object without failing!
    res = prune_backups(
        "s3://corvus-bucket/prod/",
        config=cfg,
        keep_last=1,
        older_than_days=90,
        now=now,
        s3_client=fake_s3,
    )
    assert len(res.kept) == 1
    assert res.deleted == ["s3://corvus-bucket/prod/corvus-backup-20260201T000000Z.corvus-backup.enc"]
    assert len(res.skipped_locked) == 1
    assert res.skipped_locked[0]["uri"] == "s3://corvus-bucket/prod/corvus-backup-20260101T000000Z.corvus-backup.enc"


def test_prometheus_metrics_writer(tmp_path: Path) -> None:
    mpath = tmp_path / "corvus_dr.prom"
    write_prometheus_metrics(
        mpath,
        [
            MetricSample("corvus_dr_check_passed", "1 if DR check passed.", "gauge", 1),
            MetricSample("corvus_backup_size_bytes", "Archive size.", "gauge", 4096, labels={"env": "prod"}),
        ],
    )
    text = mpath.read_text(encoding="utf-8")
    assert "# TYPE corvus_dr_check_passed gauge" in text
    assert "corvus_dr_check_passed 1" in text
    assert 'corvus_backup_size_bytes{env="prod"} 4096' in text
