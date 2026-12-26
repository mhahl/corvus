"""RFC 8628-style Device Authorization endpoints for corvus-cli login via oauth2-proxy OIDC."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets
import uuid

from flask import current_app, jsonify, request
from sqlalchemy import text

from corvus.api.v1 import api_v1_bp, json_body
from corvus.audit.logger import write_audit_event
from corvus.auth.oidc_proxy import get_client_ip
from corvus.metrics.registry import record_auth_attempt

# Fixed namespace UUID used as AAD secret_type_id for ephemeral envelope-encrypted CLI device PATs
DEVICE_AAD_NAMESPACE = uuid.UUID("7f3f9f60-9b4a-4e43-8a8d-4906e2e4c1d2")

DEVICE_CODE_TTL_SECONDS = 600
DEVICE_POLL_INTERVAL_SECONDS = 5
_USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_CLEAN_CODE_RE = re.compile(r"[^A-Za-z0-9]")


def generate_user_code() -> str:
    raw = "".join(secrets.choice(_USER_CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalize_user_code(raw: str | None) -> str:
    cleaned = _CLEAN_CODE_RE.sub("", (raw or "").strip()).upper()
    if len(cleaned) == 8:
        return f"{cleaned[:4]}-{cleaned[4:]}"
    return (raw or "").strip().upper()


def hash_device_code(device_code: str) -> str:
    return hashlib.sha256(device_code.encode("utf-8")).hexdigest()


def get_external_base_url() -> str:
    proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    host = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    if proto in {"http", "https"}:
        effective_host = host or (request.host or "").strip()
        if effective_host:
            return f"{proto}://{effective_host}".rstrip("/")
    if host:
        scheme = request.scheme or "https"
        return f"{scheme}://{host}".rstrip("/")
    return request.host_url.rstrip("/")


def _external_base_url() -> str:
    return get_external_base_url()


@api_v1_bp.route("/auth/device", methods=["POST"])
def device_auth_start():
    """Initiate a CLI device authorization flow (unauthenticated)."""
    body = json_body(required=False)
    client_name = str(body.get("client_name") or "").strip()[:120]
    engine = current_app.extensions["corvus_engine"]
    source_ip = get_client_ip(request)

    row_id = uuid.uuid4()
    device_code = secrets.token_urlsafe(32)
    user_code = generate_user_code()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=DEVICE_CODE_TTL_SECONDS)

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                SELECT app.create_cli_device_code(
                    :id, :device_code_hash, :user_code, :client_name, :requested_ip, :expires_at
                )
                """
            ),
            {
                "id": row_id,
                "device_code_hash": hash_device_code(device_code),
                "user_code": user_code,
                "client_name": client_name,
                "requested_ip": source_ip,
                "expires_at": expires_at,
            },
        )

    write_audit_event(
        engine,
        actor_type="cli_device",
        actor_id=client_name or "corvus-cli",
        action="cli_device_start",
        resource_type="auth",
        resource_id=str(row_id),
        status="allow",
        source_ip=source_ip,
        details={"client_name": client_name},
    )

    base = _external_base_url()
    verification_uri = f"{base}/device"
    return jsonify(
        {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": f"{verification_uri}?code={user_code}",
            "expires_in": DEVICE_CODE_TTL_SECONDS,
            "interval": DEVICE_POLL_INTERVAL_SECONDS,
        }
    ), 200


@api_v1_bp.route("/auth/device/token", methods=["POST"])
def device_auth_token():
    """Poll for completion of a CLI device authorization flow (unauthenticated, one-time pickup)."""
    body = json_body(required=True)
    device_code = str(body.get("device_code") or "").strip()
    if not device_code:
        return jsonify({"error": "invalid_request", "error_description": "device_code is required"}), 400

    engine = current_app.extensions["corvus_engine"]
    crypto = current_app.extensions["corvus_crypto"]
    source_ip = get_client_ip(request)

    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT id, status, approved_by, pat_id, pat_name, pat_expires_at,
                       encrypted_pat, wrapped_dek, key_version, expires_at
                FROM app.poll_cli_device_code(:device_code_hash)
                """
            ),
            {"device_code_hash": hash_device_code(device_code)},
        ).mappings().first()

    if not row:
        return jsonify({"error": "expired_token", "error_description": "Device code not found or expired"}), 400

    status = str(row["status"])
    if status == "pending":
        return jsonify({"error": "authorization_pending", "error_description": "Waiting for browser approval"}), 400
    if status == "denied":
        record_auth_attempt(plane="device", method="device_code", result="deny")
        return jsonify({"error": "access_denied", "error_description": "Device login was denied by the user"}), 400
    if status in {"expired", "consumed"}:
        return jsonify({"error": "expired_token", "error_description": "Device code expired or already used"}), 400

    if status == "approved":
        if not row["encrypted_pat"] or not row["wrapped_dek"] or row["key_version"] is None:
            return jsonify({"error": "expired_token", "error_description": "Device token already consumed"}), 400
        payload = crypto.decrypt_secret(
            bytes(row["encrypted_pat"]),
            bytes(row["wrapped_dek"]),
            int(row["key_version"]),
            node_id=row["id"],
            secret_type_id=DEVICE_AAD_NAMESPACE,
            version=1,
        )
        access_token = str(payload.get("token") or "")
        if not access_token:
            return jsonify({"error": "server_error", "error_description": "Failed to recover CLI token"}), 500

        record_auth_attempt(plane="device", method="device_code", result="allow")

        write_audit_event(
            engine,
            actor_type="user",
            actor_id=str(row["approved_by"] or "unknown"),
            action="cli_device_token_issued",
            resource_type="personalAccessTokens",
            resource_id=str(row["pat_id"]) if row["pat_id"] else None,
            resource_path=str(row["pat_name"] or ""),
            status="allow",
            source_ip=source_ip,
            details={"device_code_id": str(row["id"])},
        )
        return jsonify(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "pat_id": str(row["pat_id"]) if row["pat_id"] else None,
                "pat_name": row["pat_name"],
                "subject_id": row["approved_by"],
                "expires_at": row["pat_expires_at"].isoformat() if row["pat_expires_at"] else None,
            }
        ), 200

    return jsonify({"error": "expired_token", "error_description": "Device code is no longer valid"}), 400
