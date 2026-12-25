"""Push-only escrow-first credential rotation engine for corvus-agent."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
from typing import Any

from corvus_agent.client import CorvusClient, SecretMeta
from corvus_agent.config import AccountConfig, AgentConfig, interpolate_template
from corvus_agent.crypto import generate_password, generate_ssh_keypair
from corvus_agent.os_backend.base import OSBackend
from corvus_agent.state import AccountState, StateStore


@dataclass(frozen=True)
class RotationActionResult:
    username: str
    credential: str  # "password" | "ssh_key"
    mode: str
    action: str  # "rotated" | "skipped" | "dry_run" | "error"
    version: int | None = None
    reason: str = ""
    fingerprint: str = ""
    path: str = ""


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


def _in_failure_backoff(
    *,
    consecutive_failures: int,
    last_failed_at: str | None,
    max_consecutive_failures: int,
    failure_backoff_minutes: int,
    now: datetime,
) -> bool:
    if consecutive_failures < max_consecutive_failures:
        return False
    failed_dt = _parse_iso(last_failed_at)
    if failed_dt is None:
        return False
    return (now - failed_dt) < timedelta(minutes=failure_backoff_minutes)


def _is_due_for_rotation(
    *,
    meta: SecretMeta | None,
    applied_version: int | None,
    escrowed_version: int | None,
    last_rotated_at: str | None,
    interval_hours: int,
    rotate_before_expiry_hours: int,
    consecutive_failures: int = 0,
    last_failed_at: str | None = None,
    max_consecutive_failures: int = 3,
    failure_backoff_minutes: int = 60,
    force: bool,
    now: datetime,
) -> tuple[bool, str]:
    if force:
        return True, "forced"
    if _in_failure_backoff(
        consecutive_failures=consecutive_failures,
        last_failed_at=last_failed_at,
        max_consecutive_failures=max_consecutive_failures,
        failure_backoff_minutes=failure_backoff_minutes,
        now=now,
    ):
        return False, "failure_backoff"
    if meta is None:
        return True, "secret_missing_in_corvus"
    if meta.expired:
        return True, "secret_expired"
    if applied_version is None:
        return True, "never_applied_locally"
    if escrowed_version is not None and escrowed_version > applied_version:
        return True, "escrowed_version_pending_local_apply"

    exp_dt = _parse_iso(meta.expires_at)
    if exp_dt is not None:
        threshold = now + timedelta(hours=rotate_before_expiry_hours)
        if exp_dt <= threshold:
            return True, "approaching_expiry" if rotate_before_expiry_hours > 0 else "secret_expired"
    else:
        rot_dt = _parse_iso(last_rotated_at)
        if rot_dt is None or now - rot_dt >= timedelta(hours=interval_hours):
            return True, "interval_elapsed"

    return False, "up_to_date"


def _compute_next_due_at(
    *,
    meta: SecretMeta | None,
    last_rotated_at: str | None,
    interval_hours: int,
    rotate_before_expiry_hours: int,
) -> str | None:
    exp_dt = _parse_iso(meta.expires_at) if meta else None
    if exp_dt is not None:
        return (exp_dt - timedelta(hours=rotate_before_expiry_hours)).isoformat()
    rot_dt = _parse_iso(last_rotated_at)
    if rot_dt is not None:
        return (rot_dt + timedelta(hours=interval_hours)).isoformat()
    return None


_K8S_LABEL_DISALLOWED_RE = re.compile(r"[^A-Za-z0-9._-]+")
_K8S_LABEL_BOUNDARY_RE = re.compile(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$")


def sanitize_k8s_label_value(raw: str, *, fallback: str = "unknown") -> str:
    """Coerce an arbitrary string into a valid Kubernetes label value (<=63 chars, alnum boundaries)."""
    cleaned = _K8S_LABEL_DISALLOWED_RE.sub("-", (raw or "").strip())
    cleaned = cleaned[:63]
    cleaned = _K8S_LABEL_BOUNDARY_RE.sub("", cleaned)
    return cleaned or fallback


def _common_labels(config: AgentConfig, account: AccountConfig, backend: OSBackend) -> dict[str, str]:
    labels: dict[str, str] = {}
    for k, v in config.corvus.labels.items():
        labels[k] = sanitize_k8s_label_value(v)
    for k, v in account.labels.items():
        labels[k] = sanitize_k8s_label_value(v)
    labels.update(
        {
            "managed-by": "corvus-agent",
            "hostname": sanitize_k8s_label_value(config.host_vars.get("short_hostname", "localhost"), fallback="localhost"),
            "os": sanitize_k8s_label_value(backend.platform_name, fallback="linux"),
            "account": sanitize_k8s_label_value(account.username, fallback="user"),
        }
    )
    return labels


def _version_label(ver: int | None) -> str:
    return f"v{ver}" if ver is not None else "none"


def _best_effort_confirm_metadata(client: CorvusClient, path: str, labels: dict[str, str]) -> None:
    update_fn = getattr(client, "update_secret_metadata", None)
    if not callable(update_fn):
        return
    try:
        update_fn(path, labels)
    except Exception:
        # Non-fatal: local OS credential and escrowed secret are already consistent; next check/rotate will reconcile
        pass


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
        consecutive_failures=acc_state.password_consecutive_failures,
        last_failed_at=acc_state.password_last_failed_at,
        max_consecutive_failures=config.rotation.max_consecutive_failures,
        failure_backoff_minutes=config.rotation.failure_backoff_minutes,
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
            path=secret_path,
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="password",
            mode="push",
            action="dry_run",
            version=meta.current_version if meta else None,
            reason=f"{reason} (policy={config.password_policy.mode})",
            path=secret_path,
        )

    # Validate/provision local account before escrowing so misconfigured hosts don't burn versions
    backend.ensure_user(account)

    # Zero-lockout ordering: generate -> escrow (pending-apply) -> apply to OS -> confirm metadata (applied)
    new_password = generate_password(config.password_policy)
    expires_at = (now + timedelta(hours=config.rotation.interval_hours)).isoformat()
    base_labels = _common_labels(config, account, backend)
    base_labels["credential"] = "password"

    prev_applied_label = _version_label(acc_state.password_applied_version)
    escrow_labels = {
        **base_labels,
        "agent-status": "pending-apply",
        "agent-applied-version": prev_applied_label,
    }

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
        labels=escrow_labels,
        change_note=f"corvus-agent password rotation ({reason})",
    )
    acc_state.password_escrowed_version = upsert.version
    acc_state.password_expires_at = upsert.expires_at or expires_at

    try:
        backend.set_password(account.username, new_password)
    except Exception:
        acc_state.password_consecutive_failures += 1
        acc_state.password_last_failed_at = now.isoformat()
        _best_effort_confirm_metadata(
            client,
            secret_path,
            {
                **base_labels,
                "agent-status": "apply-failed",
                "agent-applied-version": prev_applied_label,
            },
        )
        raise

    acc_state.password_applied_version = upsert.version
    acc_state.password_rotated_at = now.isoformat()
    acc_state.password_consecutive_failures = 0
    acc_state.password_last_failed_at = None
    acc_state.last_error = None

    _best_effort_confirm_metadata(
        client,
        secret_path,
        {
            **base_labels,
            "agent-status": "applied",
            "agent-applied-version": _version_label(upsert.version),
        },
    )

    return RotationActionResult(
        username=account.username,
        credential="password",
        mode="push",
        action="rotated",
        version=upsert.version,
        reason=reason,
        path=secret_path,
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
        consecutive_failures=acc_state.ssh_consecutive_failures,
        last_failed_at=acc_state.ssh_last_failed_at,
        max_consecutive_failures=config.rotation.max_consecutive_failures,
        failure_backoff_minutes=config.rotation.failure_backoff_minutes,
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
            path=secret_path,
        )

    if dry_run:
        return RotationActionResult(
            username=account.username,
            credential="ssh_key",
            mode="push",
            action="dry_run",
            version=meta.current_version if meta else None,
            reason=f"{reason} (key_type={config.ssh_policy.key_type})",
            path=secret_path,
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
    base_labels = _common_labels(config, account, backend)
    base_labels["credential"] = "ssh-key"

    prev_applied_label = _version_label(acc_state.ssh_applied_version)
    escrow_labels = {
        **base_labels,
        "agent-status": "pending-apply",
        "agent-applied-version": prev_applied_label,
    }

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
        labels=escrow_labels,
        change_note=f"corvus-agent SSH key rotation ({reason})",
    )
    acc_state.ssh_escrowed_version = upsert.version
    acc_state.ssh_expires_at = upsert.expires_at or expires_at
    acc_state.ssh_fingerprint = keypair.fingerprint_sha256

    try:
        backend.apply_ssh_keys(
            account,
            public_key=keypair.public_key,
            private_key=keypair.private_key if account.install_client_key else None,
            key_type=keypair.key_type,
        )
    except Exception:
        acc_state.ssh_consecutive_failures += 1
        acc_state.ssh_last_failed_at = now.isoformat()
        _best_effort_confirm_metadata(
            client,
            secret_path,
            {
                **base_labels,
                "agent-status": "apply-failed",
                "agent-applied-version": prev_applied_label,
            },
        )
        raise

    acc_state.ssh_applied_version = upsert.version
    acc_state.ssh_rotated_at = now.isoformat()
    acc_state.ssh_consecutive_failures = 0
    acc_state.ssh_last_failed_at = None
    acc_state.last_error = None

    _best_effort_confirm_metadata(
        client,
        secret_path,
        {
            **base_labels,
            "agent-status": "applied",
            "agent-applied-version": _version_label(upsert.version),
        },
    )

    return RotationActionResult(
        username=account.username,
        credential="ssh_key",
        mode="push",
        action="rotated",
        version=upsert.version,
        reason=reason,
        fingerprint=keypair.fingerprint_sha256,
        path=secret_path,
    )


def run_rotation(
    config: AgentConfig,
    client: CorvusClient,
    backend: OSBackend,
    state_store: StateStore,
    *,
    account_filter: str | None = None,
    credential_filter: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
) -> list[RotationActionResult]:
    """Execute push-only credential rotation across configured accounts."""
    current_time = now or datetime.now(timezone.utc)
    selected = [a for a in config.accounts if account_filter is None or a.username == account_filter]
    if account_filter and not selected:
        raise ValueError(f"Account '{account_filter}' is not configured in {config.config_path}")
    if credential_filter is not None and credential_filter not in {"password", "ssh_key"}:
        raise ValueError(f"Invalid credential filter '{credential_filter}'; expected 'password' or 'ssh_key'")

    results: list[RotationActionResult] = []
    with state_store.locked():
        state_map = state_store.load()
        for account in selected:
            acc_state = state_map.setdefault(account.username, AccountState())

            if account.rotate_password and credential_filter in (None, "password"):
                try:
                    res = _rotate_password_push(
                        config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                    )
                except Exception as exc:
                    acc_state.last_error = str(exc)
                    res = RotationActionResult(
                        username=account.username,
                        credential="password",
                        mode="push",
                        action="error",
                        reason=str(exc),
                        path=config.resolve_password_path(account),
                    )
                results.append(res)

            if account.rotate_ssh_key and credential_filter in (None, "ssh_key"):
                try:
                    res = _rotate_ssh_push(
                        config, account, client, backend, acc_state, force=force, dry_run=dry_run, now=current_time
                    )
                except Exception as exc:
                    acc_state.last_error = str(exc)
                    res = RotationActionResult(
                        username=account.username,
                        credential="ssh_key",
                        mode="push",
                        action="error",
                        reason=str(exc),
                        path=config.resolve_ssh_path(account),
                    )
                results.append(res)

        if not dry_run:
            state_store.save(state_map)

    return results


def collect_status(
    config: AgentConfig,
    client: CorvusClient | None,
    state_store: StateStore,
    *,
    offline: bool = False,
    account_filter: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Collect local state and (unless offline) live Corvus metadata for configured accounts."""
    current_time = now or datetime.now(timezone.utc)
    selected = [a for a in config.accounts if account_filter is None or a.username == account_filter]
    if account_filter and not selected:
        raise ValueError(f"Account '{account_filter}' is not configured in {config.config_path}")

    state_map = state_store.load()
    rows: list[dict[str, Any]] = []
    for account in selected:
        acc_state = state_map.get(account.username, AccountState())
        entry: dict[str, Any] = {
            "username": account.username,
            "mode": "push",
            "password": None,
            "ssh_key": None,
            "last_error": acc_state.last_error,
        }
        if account.rotate_password:
            pw_path = config.resolve_password_path(account)
            meta = None if (offline or client is None) else client.get_secret_metadata(pw_path)
            due, reason = _is_due_for_rotation(
                meta=meta,
                applied_version=acc_state.password_applied_version,
                escrowed_version=acc_state.password_escrowed_version,
                last_rotated_at=acc_state.password_rotated_at,
                interval_hours=config.rotation.interval_hours,
                rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
                consecutive_failures=acc_state.password_consecutive_failures,
                last_failed_at=acc_state.password_last_failed_at,
                max_consecutive_failures=config.rotation.max_consecutive_failures,
                failure_backoff_minutes=config.rotation.failure_backoff_minutes,
                force=False,
                now=current_time,
            )
            remote_ver = meta.current_version if meta else None
            mismatch = (
                remote_ver is not None
                and acc_state.password_applied_version is not None
                and remote_ver != acc_state.password_applied_version
            )
            entry["password"] = {
                "path": pw_path,
                "local_applied_version": acc_state.password_applied_version,
                "local_escrowed_version": acc_state.password_escrowed_version,
                "remote_version": remote_ver,
                "remote_version_mismatch": mismatch,
                "agent_status": (meta.labels.get("agent-status") if meta else None),
                "expires_at": meta.expires_at if meta else acc_state.password_expires_at,
                "expired": meta.expired if meta else None,
                "next_due_at": _compute_next_due_at(
                    meta=meta,
                    last_rotated_at=acc_state.password_rotated_at,
                    interval_hours=config.rotation.interval_hours,
                    rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
                ),
                "due": due if not offline else None,
                "due_reason": reason if not offline else None,
                "consecutive_failures": acc_state.password_consecutive_failures,
            }
        if account.rotate_ssh_key:
            ssh_path = config.resolve_ssh_path(account)
            meta = None if (offline or client is None) else client.get_secret_metadata(ssh_path)
            due, reason = _is_due_for_rotation(
                meta=meta,
                applied_version=acc_state.ssh_applied_version,
                escrowed_version=acc_state.ssh_escrowed_version,
                last_rotated_at=acc_state.ssh_rotated_at,
                interval_hours=config.rotation.interval_hours,
                rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
                consecutive_failures=acc_state.ssh_consecutive_failures,
                last_failed_at=acc_state.ssh_last_failed_at,
                max_consecutive_failures=config.rotation.max_consecutive_failures,
                failure_backoff_minutes=config.rotation.failure_backoff_minutes,
                force=False,
                now=current_time,
            )
            remote_ver = meta.current_version if meta else None
            mismatch = (
                remote_ver is not None
                and acc_state.ssh_applied_version is not None
                and remote_ver != acc_state.ssh_applied_version
            )
            entry["ssh_key"] = {
                "path": ssh_path,
                "local_applied_version": acc_state.ssh_applied_version,
                "local_escrowed_version": acc_state.ssh_escrowed_version,
                "fingerprint": acc_state.ssh_fingerprint,
                "remote_version": remote_ver,
                "remote_version_mismatch": mismatch,
                "agent_status": (meta.labels.get("agent-status") if meta else None),
                "expires_at": meta.expires_at if meta else acc_state.ssh_expires_at,
                "expired": meta.expired if meta else None,
                "next_due_at": _compute_next_due_at(
                    meta=meta,
                    last_rotated_at=acc_state.ssh_rotated_at,
                    interval_hours=config.rotation.interval_hours,
                    rotate_before_expiry_hours=config.rotation.rotate_before_expiry_hours,
                ),
                "due": due if not offline else None,
                "due_reason": reason if not offline else None,
                "consecutive_failures": acc_state.ssh_consecutive_failures,
            }
        rows.append(entry)
    return rows
