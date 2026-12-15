"""Core credential rotation engine supporting push (escrow-first) and pull modes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
from typing import Any

from corvus_agent.client import CorvusClient, SecretMeta
from corvus_agent.config import AccountConfig, AgentConfig, interpolate_template
from corvus_agent.crypto import (
    compute_ssh_fingerprint,
    derive_public_key_from_private,
    generate_password,
    generate_ssh_keypair,
)
from corvus_agent.os_backend.base import OSBackend
from corvus_agent.state import AccountState, StateStore


@dataclass(frozen=True)
class RotationActionResult:
    username: str
    credential: str  # "password" | "ssh_key"
    mode: str
    action: str  # "rotated" | "synced" | "skipped" | "dry_run" | "error"
    version: int | None = None
    reason: str = ""
    fingerprint: str = ""


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _is_due_for_rotation(
    *,
    meta: SecretMeta | None,
    applied_version: int | None,
    escrowed_version: int | None,
    last_rotated_at: str | None,
    interval_hours: int,
    rotate_before_expiry_hours: int,
    force: bool,
    now: datetime,
) -> tuple[bool, str]:
    if force:
        return True, "forced"
    if meta is None:
        return True, "secret_missing_in_corvus"
    if meta.expired:
        return True, "secret_expired"
    if applied_version is None:
        return True, "never_applied_locally"
    if escrowed_version is not None and escrowed_version > applied_version:
        return True, "escrowed_version_pending_local_apply"
    if meta.current_version > applied_version:
        return True, "remote_version_ahead"

    exp_dt = _parse_iso(meta.expires_at)
    if exp_dt is not None:
        threshold = now + timedelta(hours=rotate_before_expiry_hours)
        if exp_dt <= threshold:
            return True, "approaching_expiry"
    else:
        rot_dt = _parse_iso(last_rotated_at)
        if rot_dt is None or now - rot_dt >= timedelta(hours=interval_hours):
            return True, "interval_elapsed"

    return False, "up_to_date"


_K8S_LABEL_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9._-]+")
_K8S_LABEL_BOUNDARY_RE = re.compile(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$")


def sanitize_k8s_label_value(raw: str, *, fallback: str = "unknown") -> str:
    """Coerce an arbitrary string into a valid Kubernetes label value (<=63 chars, alnum boundaries)."""
    cleaned = _K8S_LABEL_DISALLOWED_RE.sub("-", (raw or "").strip())
    cleaned = cleaned[:63]
    cleaned = _K8S_LABEL_BOUNDARY_RE.sub("", cleaned)
    return cleaned or fallback


def _common_labels(config: AgentConfig, backend: OSBackend, username: str) -> dict[str, str]:
    return {
        "managed-by": "corvus-agent",
        "hostname": sanitize_k8s_label_value(config.host_vars.get("short_hostname", "localhost"), fallback="localhost"),
        "os": sanitize_k8s_label_value(backend.platform_name, fallback="linux"),
        "account": sanitize_k8s_label_value(username, fallback="user"),
    }


def _rotate_password_push(
    config: AgentConfig,
    account: AccountConfig,
    client: CorvusClient,
    backend: OSBackend,
    acc_state: AccountState,
    *,
    force: bool,
    dry_run: bool,
    now: datetime,
) -> RotationActionResult:
    secret_path = config.resolve_password_path(account)
    meta = client.get_secret_metadata(secret_path)
    due, reason = _is_due_for_rotation(
        meta=meta,
        applied_version=acc_state.password_applied_version,
        escrowed_version=acc_state.password_escrowed_version,
        last_rotated_at=acc_state.password_rotated_at,
        interval_hours=config.rotation.interval_hours,
        rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
        force=force,
        now=now,
    )
    if not due:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="push",
            action="skipped",
            version=acc_state.password_applied_version,
            reason=reason,
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="push",
            action="dry_run",
            version=meta.current_version if meta else None,
            reason=reason,
        )

    # Validate/provision local account before escrowing so misconfigured hosts don't burn versions
    backend.ensure_user(account)

    # Zero-lockout ordering: generate -> escrow to Corvus -> apply to OS
    new_password = generate_password(config.password_policy)
    expires_at = (now + timedelta(hours=config.rotation.interval_hours)).isoformat()
    labels = _common_labels(config, backend, account.username)
    labels["credential"] = "password"

    upsert = client.upsert_secret(
        path=secret_path,
        secret_type="account",
        data={
            "username": account.username,
            "password": new_password,
            "url": f"ssh://{config.host_vars.get('fqdn', 'localhost')}",
            "notes": f"Rotated by corvus-agent ({reason})",
        },
        expires_at=expires_at,
        labels=labels,
        change_note=f"corvus-agent password rotation ({reason})",
    )
    acc_state.password_escrowed_version = upsert.version
    acc_state.password_expires_at = upsert.expires_at or expires_at

    backend.set_password(account.username, new_password)

    acc_state.password_applied_version = upsert.version
    acc_state.password_rotated_at = now.isoformat()
    acc_state.last_error = None
    return RotationActionResult(
        username=account.username,
        credential="password",
        mode="push",
        action="rotated",
        version=upsert.version,
        reason=reason,
    )


def _rotate_ssh_push(
    config: AgentConfig,
    account: AccountConfig,
    client: CorvusClient,
    backend: OSBackend,
    acc_state: AccountState,
    *,
    force: bool,
    dry_run: bool,
    now: datetime,
) -> RotationActionResult:
    secret_path = config.resolve_ssh_path(account)
    meta = client.get_secret_metadata(secret_path)
    due, reason = _is_due_for_rotation(
        meta=meta,
        applied_version=acc_state.ssh_applied_version,
        escrowed_version=acc_state.ssh_escrowed_version,
        last_rotated_at=acc_state.ssh_rotated_at,
        interval_hours=config.rotation.interval_hours,
        rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
        force=force,
        now=now,
    )
    if not due:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="push",
            action="skipped",
            version=acc_state.ssh_applied_version,
            reason=reason,
            fingerprint=acc_state.ssh_fingerprint or "",
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="push",
            action="dry_run",
            version=meta.current_version if meta else None,
            reason=reason,
        )

    # Validate/provision local account and SSH directory safety before escrowing
    backend.ensure_user(account)
    backend.validate_ssh_paths(account)

    ts_compact = now.strftime("%Y%m%dT%H%M%SZ")
    comment = interpolate_template(
        config.ssh_policy.comment_template,
        config.host_vars,
        username=account.username,
        timestamp=ts_compact,
    )
    keypair = generate_ssh_keypair(config.ssh_policy, comment=comment)
    expires_at = (now + timedelta(hours=config.rotation.interval_hours)).isoformat()
    labels = _common_labels(config, backend, account.username)
    labels["credential"] = "ssh-key"

    upsert = client.upsert_secret(
        path=secret_path,
        secret_type="ssh-key",
        data={
            "key_type": keypair.key_type,
            "public_key": keypair.public_key,
            "private_key": keypair.private_key,
            "passphrase": "",
        },
        expires_at=expires_at,
        labels=labels,
        change_note=f"corvus-agent SSH key rotation ({reason})",
    )
    acc_state.ssh_escrowed_version = upsert.version
    acc_state.ssh_expires_at = upsert.expires_at or expires_at
    acc_state.ssh_fingerprint = keypair.fingerprint_sha256

    backend.apply_ssh_keys(
        account,
        public_key=keypair.public_key,
        private_key=keypair.private_key if account.install_client_key else None,
        key_type=keypair.key_type,
    )

    acc_state.ssh_applied_version = upsert.version
    acc_state.ssh_rotated_at = now.isoformat()
    acc_state.last_error = None
    return RotationActionResult(
        username=account.username,
        credential="ssh_key",
        mode="push",
        action="rotated",
        version=upsert.version,
        reason=reason,
        fingerprint=keypair.fingerprint_sha256,
    )


def _sync_password_pull(
    config: AgentConfig,
    account: AccountConfig,
    client: CorvusClient,
    backend: OSBackend,
    acc_state: AccountState,
    *,
    force: bool,
    dry_run: bool,
    now: datetime,
) -> RotationActionResult:
    secret_path = config.resolve_password_path(account)
    meta = client.get_secret_metadata(secret_path)
    if meta is None:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="pull",
            action="error",
            reason=f"Secret '{secret_path}' not found in Corvus",
        )

    if not force and acc_state.password_applied_version == meta.current_version:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="pull",
            action="skipped",
            version=meta.current_version,
            reason="up_to_date",
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="pull",
            action="dry_run",
            version=meta.current_version,
            reason="remote_version_changed",
        )

    val = client.get_secret_value(secret_path, version=meta.current_version)
    password = str(val.data.get("password") or "")
    if not password:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="pull",
            action="error",
            reason=f"Secret '{secret_path}' has an empty 'password' field",
        )

    backend.ensure_user(account)
    backend.set_password(account.username, password)
    acc_state.password_escrowed_version = val.version
    acc_state.password_applied_version = val.version
    acc_state.password_rotated_at = now.isoformat()
    acc_state.password_expires_at = meta.expires_at
    acc_state.last_error = None
    return RotationActionResult(
        username=account.username,
        credential="password",
        mode="pull",
        action="synced",
        version=val.version,
        reason="pulled_from_corvus",
    )


def _sync_ssh_pull(
    config: AgentConfig,
    account: AccountConfig,
    client: CorvusClient,
    backend: OSBackend,
    acc_state: AccountState,
    *,
    force: bool,
    dry_run: bool,
    now: datetime,
) -> RotationActionResult:
    secret_path = config.resolve_ssh_path(account)
    meta = client.get_secret_metadata(secret_path)
    if meta is None:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="pull",
            action="error",
            reason=f"Secret '{secret_path}' not found in Corvus",
        )

    if not force and acc_state.ssh_applied_version == meta.current_version:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="pull",
            action="skipped",
            version=meta.current_version,
            reason="up_to_date",
            fingerprint=acc_state.ssh_fingerprint or "",
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="pull",
            action="dry_run",
            version=meta.current_version,
            reason="remote_version_changed",
        )

    val = client.get_secret_value(secret_path, version=meta.current_version)
    public_key = str(val.data.get("public_key") or "").strip()
    private_key = str(val.data.get("private_key") or "")
    key_type = str(val.data.get("key_type") or config.ssh_policy.key_type).strip() or "ed25519"
    if not public_key and private_key:
        public_key = derive_public_key_from_private(private_key)
    if not public_key:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="pull",
            action="error",
            reason=f"Secret '{secret_path}' has neither 'public_key' nor derivable 'private_key'",
        )

    fp = compute_ssh_fingerprint(public_key)
    backend.ensure_user(account)
    backend.apply_ssh_keys(
        account,
        public_key=public_key,
        private_key=private_key if account.install_client_key else None,
        key_type=key_type,
    )
    acc_state.ssh_escrowed_version = val.version
    acc_state.ssh_applied_version = val.version
    acc_state.ssh_fingerprint = fp
    acc_state.ssh_rotated_at = now.isoformat()
    acc_state.ssh_expires_at = meta.expires_at
    acc_state.last_error = None
    return RotationActionResult(
        username=account.username,
        credential="ssh_key",
        mode="pull",
        action="synced",
        version=val.version,
        reason="pulled_from_corvus",
        fingerprint=fp,
    )


def run_rotation(
    config: AgentConfig,
    client: CorvusClient,
    backend: OSBackend,
    state_store: StateStore,
    *,
    account_filter: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
) -> list[RotationActionResult]:
    """Execute credential rotation/sync across configured accounts."""
    current_time = now or datetime.now(timezone.utc)
    selected = [a for a in config.accounts if account_filter is None or a.username == account_filter]
    if account_filter and not selected:
        raise ValueError(f"Account '{account_filter}' is not configured in {config.config_path}")

    results: list[RotationActionResult] = []
    with state_store.locked():
        state_map = state_store.load()
        for account in selected:
            acc_state = state_map.setdefault(account.username, AccountState())

            if account.rotate_password:
                try:
                    if account.mode == "push":
                        res = _rotate_password_push(
                            config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                        )
                    else:
                        res = _sync_password_pull(
                            config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                        )
                except Exception as exc:
                    acc_state.last_error = str(exc)
                    res = RotationActionResult(
                        username=account.username,
                        credential="password",
                        mode=account.mode,
                        action="error",
                        reason=str(exc),
                    )
                results.append(res)

            if account.rotate_ssh_key:
                try:
                    if account.mode == "push":
                        res = _rotate_ssh_push(
                            config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                        )
                    else:
                        res = _sync_ssh_pull(
                            config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                        )
                except Exception as exc:
                    acc_state.last_error = str(exc)
                    res = RotationActionResult(
                        username=account.username,
                        credential="ssh_key",
                        mode=account.mode,
                        action="error",
                        reason=str(exc),
                    )
                results.append(res)

        if not dry_run:
            state_store.save(state_map)

    return results


def collect_status(
    config: AgentConfig,
    client: CorvusClient,
    state_store: StateStore,
) -> list[dict[str, Any]]:
    """Collect local state and live Corvus metadata for all configured accounts."""
    state_map = state_store.load()
    rows: list[dict[str, Any]] = []
    for account in config.accounts:
        acc_state = state_map.get(account.username, AccountState())
        entry: dict[str, Any] = {
            "username": account.username,
            "mode": account.mode,
            "password": None,
            "ssh_key": None,
            "last_error": acc_state.last_error,
        }
        if account.rotate_password:
            pw_path = config.resolve_password_path(account)
            meta = client.get_secret_metadata(pw_path)
            entry["password"] = {
                "path": pw_path,
                "local_applied_version": acc_state.password_applied_version,
                "local_escrowed_version": acc_state.password_escrowed_version,
                "remote_version": meta.current_version if meta else None,
                "expires_at": meta.expires_at if meta else None,
                "expired": meta.expired if meta else None,
            }
        if account.rotate_ssh_key:
            ssh_path = config.resolve_ssh_path(account)
            meta = client.get_secret_metadata(ssh_path)
            entry["ssh_key"] = {
                "path": ssh_path,
                "local_applied_version": acc_state.ssh_applied_version,
                "local_escrowed_version": acc_state.ssh_escrowed_version,
                "fingerprint": acc_state.ssh_fingerprint,
                "remote_version": meta.current_version if meta else None,
                "expires_at": meta.expires_at if meta else None,
                "expired": meta.expired if meta else None,
            }
        rows.append(entry)
    return rows
