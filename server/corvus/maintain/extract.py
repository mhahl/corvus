"""Offline, read-only granular secret extraction from a Corvus backup archive."""
from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from corvus.crd.exporters import _dump_secret_yaml
from corvus.crd.models import API_VERSION
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.maintain.archive import BackupArchiveError, open_and_verify_archive_bundle
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.schemas import SecretTypeSchemaSpec


@dataclass(frozen=True)
class ExtractedSecret:
    path: str
    name: str
    node_id: str
    secret_type: str
    version: int
    current_version: int
    deleted_at: str | None
    expires_at: str | None
    labels: dict[str, str]
    data: dict[str, Any]
    yaml_doc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "node_id": self.node_id,
            "secret_type": self.secret_type,
            "version": self.version,
            "current_version": self.current_version,
            "deleted_at": self.deleted_at,
            "expires_at": self.expires_at,
            "labels": self.labels,
            "data": self.data,
        }


def _normalize_path(raw: str) -> str:
    cleaned = "/" + raw.strip().strip("/")
    return cleaned if cleaned != "/" else "/"


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    val = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(val)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def extract_secrets_from_archive(
    archive_path: Path,
    *,
    master_keys: dict[int, bytes],
    active_key_version: int | None = None,
    passphrase: str | None = None,
    private_key: str | None = None,
    secret_path: str | None = None,
    path_prefix: str | None = None,
    version: int | None = None,
    include_deleted: bool = False,
) -> list[ExtractedSecret]:
    """Decrypt and extract matching secret(s) offline from a backup archive without touching any DB."""
    if bool(secret_path) == bool(path_prefix):
        raise BackupArchiveError("Specify exactly one of --path or --prefix for extract-secret")
    if not master_keys:
        raise BackupArchiveError("Master KEKs are required to decrypt extracted secrets")

    norm_exact = _normalize_path(secret_path) if secret_path else None
    norm_prefix = _normalize_path(path_prefix) if path_prefix else None
    eff_active = active_key_version if active_key_version in master_keys else max(master_keys)
    crypto = EnvelopeCrypto(master_keys, eff_active)

    with open_and_verify_archive_bundle(
        archive_path,
        passphrase=passphrase,
        private_key=private_key,
    ) as unpacked:
        nodes = _load_jsonl(unpacked.tables_dir / "nodes.jsonl")
        secrets_rows = {str(r["node_id"]): r for r in _load_jsonl(unpacked.tables_dir / "secrets.jsonl")}
        secret_types = {str(r["id"]): r for r in _load_jsonl(unpacked.tables_dir / "secret_types.jsonl")}
        versions_by_node: dict[str, dict[int, dict[str, Any]]] = {}
        for sv in _load_jsonl(unpacked.tables_dir / "secret_versions.jsonl"):
            versions_by_node.setdefault(str(sv["node_id"]), {})[int(sv["version"])] = sv

        matched_nodes: list[dict[str, Any]] = []
        for node in nodes:
            if node.get("node_type") != "secret":
                continue
            if node.get("deleted_at") is not None and not include_deleted:
                continue
            full_path = str(node.get("full_path") or "")
            if norm_exact is not None and full_path == norm_exact:
                matched_nodes.append(node)
            elif norm_prefix is not None:
                if norm_prefix == "/" or full_path == norm_prefix or full_path.startswith(norm_prefix + "/"):
                    matched_nodes.append(node)

        matched_nodes.sort(key=lambda n: (str(n.get("full_path") or ""), str(n.get("deleted_at") or "")))
        extracted: list[ExtractedSecret] = []

        for node in matched_nodes:
            node_id_str = str(node["id"])
            sec = secrets_rows.get(node_id_str)
            if not sec:
                continue
            st = secret_types.get(str(sec["secret_type_id"]))
            if not st:
                raise BackupArchiveError(f"SecretType {sec['secret_type_id']} not found in archive")

            target_ver = version if version is not None else int(sec["current_version"])
            sv = (versions_by_node.get(node_id_str) or {}).get(target_ver)
            if not sv:
                if norm_exact is not None:
                    raise BackupArchiveError(
                        f"Version v{target_ver} not found for secret '{node['full_path']}' in archive"
                    )
                continue

            enc_payload = base64.b64decode(sv["encrypted_payload"]["__b64__"])
            wrapped_dek = base64.b64decode(sv["wrapped_dek"]["__b64__"])
            payload = crypto.decrypt_secret(
                enc_payload,
                wrapped_dek,
                int(sv["key_version"]),
                node_id=uuid.UUID(node_id_str),
                secret_type_id=uuid.UUID(str(sec["secret_type_id"])),
                version=target_ver,
            )

            schema = SecretTypeSchemaSpec.model_validate(st["schema_spec"])
            data_map: dict[str, Any] = {}
            static_ids: set[str] = set()
            for f in schema.inputs.fields:
                static_ids.add(f.id)
                val = payload.get(f.id, "")
                data_map[f.id] = "" if val is None else str(val)
            if schema.inputs.allow_extra_fields:
                for k in sorted(payload.keys()):
                    if k not in static_ids:
                        val = payload.get(k, "")
                        data_map[k] = "" if val is None else str(val)

            expires_dt = _parse_iso_dt(sec.get("expires_at"))
            exp = evaluate_expiry(expires_dt)
            labels = dict(sorted((sec.get("custom_metadata") or {}).items()))

            crd_doc = {
                "apiVersion": API_VERSION,
                "kind": "Secret",
                "metadata": {
                    "name": str(node["name"]),
                    "path": str(node["full_path"]),
                    "labels": labels,
                },
                "spec": {
                    "secretType": str(st["name"]),
                    "expiresAt": exp.isoformat,
                    "data": data_map,
                },
                "status": {
                    "redacted": False,
                    "extractedFromBackup": True,
                    "extractedVersion": target_ver,
                    "currentVersion": int(sec["current_version"]),
                    "deletedAt": node.get("deleted_at"),
                },
            }
            extracted.append(
                ExtractedSecret(
                    path=str(node["full_path"]),
                    name=str(node["name"]),
                    node_id=node_id_str,
                    secret_type=str(st["name"]),
                    version=target_ver,
                    current_version=int(sec["current_version"]),
                    deleted_at=node.get("deleted_at"),
                    expires_at=exp.isoformat,
                    labels=labels,
                    data=data_map,
                    yaml_doc=_dump_secret_yaml(crd_doc),
                )
            )

        return extracted
