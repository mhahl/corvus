"""Unit tests for offline unified Recovery Kit, GF(256) Shamir's Secret Sharing, and air-gapped CLI."""
from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from corvus.maintain.crypto_utils import generate_backup_keypair
from corvus.maintain.recovery_kit import (
    RecoveryKitError,
    RecoveryPayload,
    _gf_inv,
    _gf_mul,
    combine_bytes_shamir,
    combine_keys_shamir,
    export_passphrase_kit,
    extract_share_tokens_from_text,
    recover_passphrase_kit,
    split_bytes_shamir,
    split_keys_shamir,
    write_shamir_cards,
)
from corvus.maintain.standalone import cli as dr_cli


def _sample_payload(*, include_backup_key: bool = True) -> RecoveryPayload:
    kp = generate_backup_keypair() if include_backup_key else None
    return RecoveryPayload(
        master_keys={
            1: b"11111111111111111111111111111111",
            2: b"22222222222222222222222222222222",
        },
        active_key_version=2,
        backup_private_key=kp.private_key if kp else None,
        label="prod-dr-test",
    )


def test_gf256_invariants() -> None:
    for a in range(1, 256):
        inv = _gf_inv(a)
        assert _gf_mul(a, inv) == 1
        assert _gf_mul(inv, a) == 1
        assert _gf_mul(a, 0) == 0
        assert _gf_mul(a, 1) == a


@pytest.mark.parametrize("threshold,total", [(1, 1), (2, 3), (3, 5), (5, 5)])
def test_shamir_bytes_roundtrip(threshold: int, total: int) -> None:
    secret = os.urandom(64)
    shares = split_bytes_shamir(secret, threshold=threshold, shares=total)
    assert len(shares) == total
    # Exact threshold subset from tail
    assert combine_bytes_shamir(shares[-threshold:]) == secret
    # Full set
    assert combine_bytes_shamir(shares) == secret


def test_unified_shamir_split_and_combine_with_tamper_detection(tmp_path: Path) -> None:
    payload = _sample_payload(include_backup_key=True)
    bundle = split_keys_shamir(payload, threshold=3, shares=5)
    assert bundle.threshold == 3
    assert bundle.total_shares == 5
    assert "kek_v1" in bundle.key_fingerprints
    assert "kek_v2" in bundle.key_fingerprints
    assert "backup_key" in bundle.key_fingerprints

    # Write custody cards with 0600 permissions
    cards = write_shamir_cards(bundle, tmp_path / "cards")
    assert len(cards) == 5
    for card in cards:
        assert stat.S_IMODE(card.stat().st_mode) == 0o600

    # Extract 3 cards (1, 3, 5) and combine
    tokens = []
    for idx in (0, 2, 4):
        tokens.extend(extract_share_tokens_from_text(cards[idx].read_text(encoding="utf-8")))
    recovered = combine_keys_shamir(tokens)
    assert recovered.master_keys == payload.master_keys
    assert recovered.active_key_version == 2
    assert recovered.backup_private_key == payload.backup_private_key
    assert recovered.label == "prod-dr-test"

    # Combining > M (4 shares) also succeeds
    four_tokens = [bundle.shares[0], bundle.shares[1], bundle.shares[3], bundle.shares[4]]
    assert combine_keys_shamir(four_tokens).master_keys == payload.master_keys

    # Insufficient shares (< M) must fail
    with pytest.raises(RecoveryKitError, match="Insufficient Shamir shares"):
        combine_keys_shamir(tokens[:2])

    # Duplicate share index must fail
    with pytest.raises(RecoveryKitError, match="Duplicate Shamir share"):
        combine_keys_shamir([tokens[0], tokens[0], tokens[1]])

    # Corrupted share payload (flip last char) must fail SHA-256 integrity check
    bad_tok = tokens[2][:-1] + ("A" if tokens[2][-1] != "A" else "B")
    with pytest.raises(RecoveryKitError):
        combine_keys_shamir([tokens[0], tokens[1], bad_tok])


def test_passphrase_recovery_kit_roundtrip_and_tamper() -> None:
    payload = _sample_payload(include_backup_key=True)
    kit = export_passphrase_kit(payload, "correct-horse-battery-staple", time_cost=2, memory_cost_kib=16384)
    assert kit["header"]["contains_master_keys"] is True
    assert kit["header"]["contains_backup_private_key"] is True
    assert kit["header"]["key_versions"] == [1, 2]

    recovered = recover_passphrase_kit(kit, "correct-horse-battery-staple")
    assert recovered.master_keys == payload.master_keys
    assert recovered.backup_private_key == payload.backup_private_key

    # Wrong passphrase fails
    with pytest.raises(RecoveryKitError, match="incorrect passphrase"):
        recover_passphrase_kit(kit, "wrong-passphrase")

    # Tampered header metadata (AAD) fails
    tampered = json.loads(json.dumps(kit))
    tampered["header"]["label"] = "evil-label"
    with pytest.raises(RecoveryKitError, match="tampered"):
        recover_passphrase_kit(tampered, "correct-horse-battery-staple")


def test_airgapped_cli_export_and_recover_zero_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify corvus-maintain recover-keys works with ZERO CORVUS_* env variables set."""
    runner = CliRunner()
    kp = generate_backup_keypair()
    priv_file = tmp_path / "bsec.key"
    priv_file.write_text(kp.private_key, encoding="utf-8")
    cards_dir = tmp_path / "shamir-cards"
    keys_json = json.dumps({"1": base64.b64encode(b"a" * 32).decode("ascii")})

    # Export unified Shamir kit (3-of-5)
    res_export = runner.invoke(
        dr_cli,
        [
            "export-recovery-kit",
            "--mode",
            "shamir",
            "--threshold",
            "3",
            "--shares",
            "5",
            "--backup-private-key-file",
            str(priv_file),
            "--label",
            "airgap-test",
            "-o",
            str(cards_dir),
            "--json",
        ],
        env={"CORVUS_MASTER_KEYS_JSON": keys_json, "CORVUS_ACTIVE_KEY_VERSION": "1"},
    )
    assert res_export.exit_code == 0, res_export.output

    # Strip ALL CORVUS_* env vars before running recover-keys
    for k in list(os.environ.keys()):
        if k.startswith("CORVUS_"):
            monkeypatch.delenv(k, raising=False)

    # Verify-only mode prints fingerprints, NOT raw key material
    res_verify = runner.invoke(
        dr_cli,
        ["recover-keys", "--shares-file", str(cards_dir), "--verify-only"],
        env={},
    )
    assert res_verify.exit_code == 0, res_verify.output
    verify_data = json.loads(res_verify.output)
    assert verify_data["verified"] is True
    assert verify_data["has_backup_private_key"] is True
    assert kp.private_key not in res_verify.output

    # Recover to 0600 env file with completely empty env
    out_env = tmp_path / "recovered.env"
    res_rec = runner.invoke(
        dr_cli,
        ["recover-keys", "--shares-file", str(cards_dir), "--output-format", "env", "-o", str(out_env)],
        env={},
    )
    assert res_rec.exit_code == 0, res_rec.output
    assert stat.S_IMODE(out_env.stat().st_mode) == 0o600
    content = out_env.read_text(encoding="utf-8")
    assert "CORVUS_MASTER_KEYS_JSON=" in content
    assert kp.private_key in content

    # Also test split --backup-key-only export
    bkey_kit = tmp_path / "bkey-kit.json"
    res_bkey = runner.invoke(
        dr_cli,
        [
            "export-recovery-kit",
            "--mode",
            "passphrase",
            "--backup-key-only",
            "--backup-private-key-file",
            str(priv_file),
            "--passphrase",
            "split-pass-123",
            "-o",
            str(bkey_kit),
        ],
        env={},
    )
    assert res_bkey.exit_code == 0, res_bkey.output
    res_bkey_rec = runner.invoke(
        dr_cli,
        ["recover-keys", "--kit-file", str(bkey_kit), "--passphrase", "split-pass-123", "--output-format", "json"],
        env={},
    )
    assert res_bkey_rec.exit_code == 0, res_bkey_rec.output
    rec_json = json.loads(res_bkey_rec.output)
    assert "master_keys" not in rec_json
    assert rec_json["backup_private_key"] == kp.private_key
